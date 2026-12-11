"""Strict live-catalog trust contract for the v0.6.0 opt-in APT/DNF client.

The client still plans only: none of these tests authorize --apply, edit
package-manager sources, trust unsigned metadata or claim native VM support.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import ssl
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import HTTPSHandler, ProxyHandler

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "client_catalog_trust", ROOT / "client/repocache_client.py"
)
assert spec is not None and spec.loader is not None
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)

SERVER = "https://cache.example.invalid"
URL = SERVER + "/.well-known/repocache/catalog.json"
VALID = {
    "schema": 1,
    "repositories": [{
        "upstream": "https://mirror.example.invalid/debian/",
        "cache": SERVER + "/__repocache/repos/debian-main/",
    }],
}


def _catalog(monkeypatch, document):
    monkeypatch.setattr(client, "_fetch_json", lambda *_a, **_kw: document)
    return client._catalog(SERVER)


def test_exact_active_only_catalog_is_read_only_and_interoperable(monkeypatch):
    expected = _catalog(monkeypatch, VALID)
    assert expected == VALID
    assert client._mapped(
        {"urls": ["https://mirror.example.invalid/debian/dists/trixie/"]},
        expected,
    )
    assert not client._mapped(
        {"urls": ["https://foreign.example.invalid/debian/"]},
        expected,
    )
    assert _catalog(monkeypatch, {"schema": 1, "repositories": []}) == {
        "schema": 1, "repositories": [],
    }
    # Schema 1 also remains compatible with the audited legacy explicit
    # per-path NGINX approval catalog; it remains read-only here.
    legacy = {"schema": 1, "repositories": [{
        "upstream": "https://deb.debian.org/debian/",
        "cache": SERVER + "/debian/",
    }]}
    assert _catalog(monkeypatch, legacy) == legacy


@pytest.mark.parametrize("document", [
    {"schema": True, "repositories": []},
    {"schema": 1.0, "repositories": []},
    {"schema": "1", "repositories": []},
    {"schema": 2, "repositories": []},
    {"schema": 1, "repositories": {}, "extra": "ignored?"},
    {"schema": 1, "repositories": [{}]},
    {"schema": 1, "repositories": [{"upstream": "https://x.example/",
                                    "cache": SERVER + "/__repocache/repos/x/",
                                    "priority": 9}]},
    {"schema": 1, "repositories": [VALID["repositories"][0]] * 2},
    {"schema": 1, "repositories": [
        VALID["repositories"][0],
        {"upstream": "https://another.example.invalid/repository/",
         "cache": VALID["repositories"][0]["cache"]},
    ]},
    {"schema": 1, "repositories": [
        VALID["repositories"][0],
        {"upstream": VALID["repositories"][0]["upstream"],
         "cache": SERVER + "/__repocache/repos/other-id/"},
    ]},
    {"schema": 1, "repositories": [{
        **VALID["repositories"][0],
        "cache": SERVER + "/evil//repo/",
    }]},
    {"schema": 1, "repositories": [{
        **VALID["repositories"][0],
        "cache": SERVER + "/__repocache/repos/../../evil/",
    }]},
    {"schema": 1, "repositories": [{
        **VALID["repositories"][0],
        "cache": SERVER + "/__repocache/repos/%2e%2e/",
    }]},
    {"schema": 1, "repositories": [{
        **VALID["repositories"][0],
        "cache": "https://foreign.example.invalid/__repocache/repos/debian-main/",
    }]},
    {"schema": 1, "repositories": [{
        **VALID["repositories"][0],
        "upstream": "http://mirror.example.invalid/debian/",
    }]},
])
def test_unsupported_or_forged_active_catalog_fails_closed(monkeypatch, document):
    with pytest.raises(client.ClientError):
        _catalog(monkeypatch, document)


def test_duplicate_json_object_keys_are_rejected_without_last_wins():
    for body in (
        b'{"schema":1,"schema":1,"repositories":[]}',
        b'{"schema":1,"repositories":[{"upstream":"https://a.example/",'
        b'"upstream":"https://b.example/","cache":'
        b'"https://cache.example.invalid/__repocache/repos/a/"}]}',
    ):
        with pytest.raises(client.ClientError, match="Duplicate catalog"):
            json.loads(body, object_pairs_hook=client._strict_catalog_pairs)


@pytest.mark.parametrize("raw", [b'NaN', b'Infinity', b'-Infinity'])
def test_nonfinite_catalog_json_is_refused(raw, monkeypatch):
    assert len(raw) < client.MAX_CATALOG_BYTES
    with pytest.raises(client.ClientError):
        json.loads(
            raw, parse_constant=lambda _v: (_ for _ in ()).throw(
                client.ClientError("Non-finite catalog value"),
            ),
        )


class Response:
    def __init__(self, url=URL, status=200, payload=b'{"schema":1,"repositories":[]}'):
        self.url = url
        self.status = status
        self.payload = payload
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def read(self, size):
        return self.payload[:size]


@pytest.mark.parametrize("url,status", [
    (URL, 200),
    (URL + "?redirected=true", 200),
    ("https://foreign.example.invalid/steal", 200),
    (URL, 206),
])
def test_fetch_uses_verified_tls_no_ambient_proxy_and_disables_redirects(
    monkeypatch, url, status,
):
    captured = {}
    def make_opener(*handlers):
        captured["handlers"] = handlers
        class Opener:
            def open(self, request, *, timeout):
                captured["request"] = request
                captured["timeout"] = timeout
                return Response(url=url, status=status)
        return Opener()
    monkeypatch.setattr(client, "build_opener", make_opener)
    monkeypatch.setattr(client, "urlopen",
                        lambda *_a, **_kw: pytest.fail("ambient urllib forbidden"))
    if url == URL and status == 200:
        assert client._fetch_json(URL, max_bytes=client.MAX_CATALOG_BYTES) == {
            "schema": 1, "repositories": [],
        }
    else:
        with pytest.raises(client.ClientError, match="response origin or status"):
            client._fetch_json(URL, max_bytes=client.MAX_CATALOG_BYTES)
    assert captured["request"].full_url == URL
    assert captured["timeout"] == 5
    handlers = captured["handlers"]
    assert len(handlers) == 3
    assert isinstance(handlers[0], ProxyHandler)
    assert handlers[0].proxies == {}
    assert isinstance(handlers[1], client._RejectRedirects)
    assert handlers[1].redirect_request(None, None, 302, "moved", {},
                                        "https://foreign.example.invalid/") is None
    assert isinstance(handlers[2], HTTPSHandler)


def test_fetch_json_refuses_oversize_and_ambiguous_json(monkeypatch):
    bodies = [
        b'{"schema":1,"schema":1,"repositories":[]}',
        b'{"schema":NaN,"repositories":[]}',
        b'{"schema":1,"repositories":[]}' + b' ' * 600,
    ]
    for raw in bodies:
        class Opener:
            def open(self, request, *, timeout):
                return Response(payload=raw)
        monkeypatch.setattr(client, "build_opener", lambda *_: Opener())
        with pytest.raises(client.ClientError, match="|".join((
            "Duplicate catalog", "Non-finite catalog", "Catalog too large",
        ))):
            client._fetch_json(URL, max_bytes=512)


@pytest.mark.parametrize("bad", [
    "https://CACHE.example.invalid",
    "https://cache.example.invalid:0443",
    "https://cache.example.invalid:000443",
    "https://cache.example.invalid:0x1bb",
    "https://cache.example.invalid.:443",
    "https://[2001:0DB8::1]",
])
def test_explicit_or_installed_client_server_origin_refuses_noncanonical_authority(bad):
    with pytest.raises(client.ClientError, match="canonical HTTPS origin|Invalid server address"):
        client._server(bad)


@pytest.mark.parametrize("good", [
    "https://cache.example.invalid",
    "https://cache.example.invalid:443",
    "https://cache.example.invalid:18443/",
    "https://127.0.0.1:18443",
    "https://[2001:db8::1]:443",
])
def test_canonical_origin_remains_compatible_with_existing_cli_config(good):
    assert client._server(good) == good.rstrip("/")


def test_explicit_catalog_tls_context_cannot_disable_verification(monkeypatch):
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    monkeypatch.setattr(client, "build_opener", lambda *_:
                        pytest.fail("Insecure TLS context reached transport"))
    with pytest.raises(client.ClientError, match="verification is required"):
        client._fetch_json(URL, max_bytes=512, context=context)


def test_explicit_catalog_context_enforces_real_loopback_tls_despite_ambient_ca(
        tmp_path, monkeypatch):
    import ssl

    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from ci_client_native_fallback import HTTPBackend, temporary_tls_identity

    www = tmp_path / "www"
    catalog_path = www / ".well-known/repocache/catalog.json"
    catalog_path.parent.mkdir(parents=True)
    trusted, key = temporary_tls_identity(tmp_path, "catalog-trusted")
    wrong, _ = temporary_tls_identity(tmp_path, "catalog-wrong")
    backend = HTTPBackend(www, certificate=trusted, key=key)
    try:
        server = backend.origin.removesuffix("/repo/")
        document = {"schema": 1, "repositories": [{
            "upstream": "https://mirror.example.invalid/debian/",
            "cache": server + "/__repocache/repos/debian-main/",
        }]}
        catalog_path.write_text(json.dumps(document))
        monkeypatch.setenv("SSL_CERT_FILE", str(trusted))
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "ambient.keys"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(wrong))
        with pytest.raises(client.ClientError, match="Catalog unavailable"):
            client._catalog(server, context=context)
        assert not backend.hits
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(trusted))
        assert client._catalog(server, context=context) == document
        assert backend.hits == ["GET /.well-known/repocache/catalog.json"]
        assert not (tmp_path / "ambient.keys").exists()
    finally:
        backend.close()


@pytest.fixture(scope="module")
def trust_certificates(tmp_path_factory):
    from scripts.ci_client_native_fallback import checked

    root = tmp_path_factory.mktemp("explicit-tls")
    ca, ca_key = root / "ca.pem", root / "ca.key"
    checked([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Disposable catalog CA", "-keyout", str(ca_key), "-out", str(ca),
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])
    key, request = root / "server.key", root / "server.csr"
    checked([
        "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(request),
    ])
    extensions = root / "leaf.cnf"
    extensions.write_text(
        "[server]\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "[other]\nbasicConstraints=critical,CA:FALSE\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.2\n",
        encoding="ascii",
    )
    certificates = {"ca": ca, "key": key}
    for serial, (name, section, self_signed) in enumerate((
        ("signed", "server", False), ("other_name", "other", False),
        ("self_signed", "server", True), ("replacement", "server", True),
    ), start=100):
        cert = root / f"{name}.pem"
        signer = (["-signkey", str(key)] if self_signed else
                  ["-CA", str(ca), "-CAkey", str(ca_key)])
        checked([
            "openssl", "x509", "-req", "-in", str(request), "-days", "1",
            *signer, "-set_serial", str(serial), "-extfile", str(extensions),
            "-extensions", section, "-out", str(cert),
        ])
        certificates[name] = cert

    # Give the signed leaf an ordered interval wholly in the past.
    (root / "index").touch()
    (root / "serial").write_text("2000\n", encoding="ascii")
    config = root / "ca.cnf"
    config.write_text(
        "[ca]\ndefault_ca=fixture\n[fixture]\n"
        f"database={root / 'index'}\nserial={root / 'serial'}\n"
        f"new_certs_dir={root}\ncertificate={ca}\nprivate_key={ca_key}\n"
        "default_md=sha256\npolicy=fixture_subject\n"
        "[fixture_subject]\ncommonName=supplied\n",
        encoding="ascii",
    )
    expired = root / "expired.pem"
    checked([
        "openssl", "ca", "-batch", "-config", str(config), "-extfile", str(extensions),
        "-extensions", "server", "-startdate", "20000101000000Z",
        "-enddate", "20000102000000Z", "-notext", "-in", str(request), "-out", str(expired),
    ])
    certificates["expired"] = expired
    return certificates


def _der_fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))).hexdigest()


@pytest.fixture
def trust_catalog(tmp_path, trust_certificates):
    from scripts.ci_client_native_fallback import HTTPBackend

    www = tmp_path / "www"
    catalog = www / ".well-known/repocache/catalog.json"
    catalog.parent.mkdir(parents=True)
    catalog.write_text('{"schema":1,"repositories":[]}', encoding="ascii")

    @contextmanager
    def serve(identity):
        backend = HTTPBackend(
            www, certificate=trust_certificates[identity], key=trust_certificates["key"],
        )
        try:
            yield backend.origin.removesuffix("/repo/"), backend.hits
        finally:
            backend.close()

    return serve


@pytest.mark.parametrize(("anchor", "peer", "ca_count"), [
    ("ca", "signed", 1), ("self_signed", "self_signed", 0),
])
def test_preflight_selected_native_trust_forms(
    anchor, peer, ca_count, trust_certificates, trust_catalog,
):
    pem = trust_certificates[anchor].read_bytes()
    if anchor == "self_signed":
        pem = pem.replace(b"\n", b"\r\n").removesuffix(b"\r\n")
    context = client._explicit_tls_trust_context(pem, _der_fingerprint(pem))
    assert context.cert_store_stats() == {"x509": 1, "x509_ca": ca_count, "crl": 0}
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert not context.hostname_checks_common_name
    assert context.verify_flags == ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).verify_flags
    with trust_catalog(peer) as (origin, hits):
        assert client._catalog(origin, context=context) == {"schema": 1, "repositories": []}
        assert hits == ["GET /.well-known/repocache/catalog.json"]


def test_preflight_refuses_invalid_or_mixed_inputs(trust_certificates):
    pem = trust_certificates["ca"].read_bytes()
    fingerprint = _der_fingerprint(pem)
    with pytest.raises(client.ClientError, match="fingerprint mismatch"):
        client._explicit_tls_trust_context(pem, "0" * 64)
    for bad in (None, b"0" * 64, fingerprint.upper(), fingerprint + "\n", "0:" * 32):
        with pytest.raises(client.ClientError, match="Invalid explicit TLS SHA-256 fingerprint"):
            client._explicit_tls_trust_context(pem, bad)

    for bad in (
        None, bytearray(pem), b"", b"x" * 65_537, b"-----BEGIN CERTIFICATE-----\n",
        pem + pem, pem + b"extra", pem + trust_certificates["key"].read_bytes(),
        b"secret input\n" + pem,
    ):
        with pytest.raises(client.ClientError, match="^Invalid explicit TLS certificate material$"):
            client._explicit_tls_trust_context(bad, fingerprint)

    der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    for bad in (der + der, der + b"extra", b"\x30\x00", b"\x30\x81\x00"):
        disguised = (b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(bad)
                     + b"-----END CERTIFICATE-----\n")
        with pytest.raises(client.ClientError, match="^Invalid explicit TLS certificate material$"):
            client._explicit_tls_trust_context(disguised, hashlib.sha256(bad).hexdigest())


def test_preflight_refuses_a_prepopulated_native_store(monkeypatch, trust_certificates):
    pem = trust_certificates["ca"].read_bytes()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem.decode("ascii"))
    monkeypatch.setattr(ssl, "SSLContext", lambda *_: context)
    with pytest.raises(client.ClientError, match="Isolated explicit TLS trust is unavailable"):
        client._explicit_tls_trust_context(pem, _der_fingerprint(pem))


@pytest.mark.parametrize(("anchor", "peer", "verify_code"), [
    ("ca", "other_name", 64),
    ("ca", "expired", 10),
    ("self_signed", "replacement", 18),
    ("signed", "signed", 20),
])
def test_preflight_defers_identity_and_validity_to_native_verification(
    anchor, peer, verify_code, trust_certificates, trust_catalog,
):
    pem = trust_certificates[anchor].read_bytes()
    context = client._explicit_tls_trust_context(pem, _der_fingerprint(pem))
    with trust_catalog(peer) as (origin, hits):
        with pytest.raises(URLError) as error:
            client._fetch_json(origin + "/.well-known/repocache/catalog.json",
                               max_bytes=client.MAX_CATALOG_BYTES, context=context)
        assert isinstance(error.value.reason, ssl.SSLCertVerificationError)
        assert error.value.reason.verify_code == verify_code
        assert not hits


@pytest.mark.parametrize("ambient", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_preflight_ignores_ambient_trust_keylog_and_proxy(
    ambient, tmp_path, monkeypatch, trust_certificates, trust_catalog,
):
    from scripts.ci_client_native_fallback import checked

    ca = trust_certificates["ca"]
    capath = tmp_path / "ambient-ca"
    capath.mkdir()
    subject_hash = checked(["openssl", "x509", "-in", str(ca), "-subject_hash",
                            "-noout"]).stdout.strip()
    (capath / (subject_hash + ".0")).symlink_to(ca)
    keylog = tmp_path / "ambient.keys"
    monkeypatch.setenv("SSL_CERT_FILE", str(ca if ambient == "SSL_CERT_FILE" else
                                           tmp_path / "missing-ca.pem"))
    monkeypatch.setenv("SSL_CERT_DIR", str(capath if ambient == "SSL_CERT_DIR" else
                                          tmp_path / "missing-ca-dir"))
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("no_proxy", "")
    before = os.environ.copy()
    unrelated = trust_certificates["self_signed"].read_bytes()
    context = client._explicit_tls_trust_context(unrelated, _der_fingerprint(unrelated))
    with trust_catalog("signed") as (origin, hits):
        with pytest.raises(client.ClientError, match="Catalog unavailable"):
            client._catalog(origin, context=context)
        assert not hits
        selected = ca.read_bytes()
        context = client._explicit_tls_trust_context(selected, _der_fingerprint(selected))
        assert client._catalog(origin, context=context) == {"schema": 1, "repositories": []}
        assert context.keylog_filename is None
        assert not keylog.exists()
        assert os.environ == before

        # The unchanged no-context path still uses the default CA sources.
        monkeypatch.delenv("SSLKEYLOGFILE")
        assert client._catalog(origin) == {"schema": 1, "repositories": []}
        assert hits == ["GET /.well-known/repocache/catalog.json"] * 2
