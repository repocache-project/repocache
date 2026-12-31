"""Client/derived catalog schema contract, without publication or sources edits."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from repocache.server_derived_catalog_candidate_v1 import (
    DerivedCatalogCandidateError,
    preview_derived_catalog_from_nginx_dump,
)
from repocache.server_nginx_repository_bundle_v1 import (
    render_repository_nginx_bundle_candidate,
)

from test_server_derived_catalog_candidate_v1 import (
    doc, dump, https_dump, preview, strict_preview,
)

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "isolated_native_client_v06_catalog", ROOT / "client/repocache_client.py"
)
assert spec and spec.loader
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def _candidate(*, disabled=()):
    doc = json.loads(
        (ROOT / "docs/examples/server-install-v1.json").read_text("utf-8")
    )
    doc["repositories"][1]["id"] = "almalinux-baseos"
    for row in doc["repositories"]:
        row["desired_state"] = (
            "disabled" if row["id"] in disabled else "active"
        )
    pins = {
        row["id"]: {"mirror.example.invalid": ["8.8.8.8"]}
        for row in doc["repositories"] if row["desired_state"] == "active"
    }
    ca = "/etc/ssl/certs/ca-certificates.crt"
    bundle = render_repository_nginx_bundle_candidate(
        doc, expected_state_generation=0,
        candidate_pins_by_repository=pins, ca_bundle_path=ca,
    )
    nginx_text = ("http {\n" + bundle["http_upstream_fragment"]
                  + "server {\n" + bundle["server_location_fragment"]
                  + "}\n}\n")
    return preview_derived_catalog_from_nginx_dump(
        doc, candidate_pins_by_repository=pins, ca_bundle_path=ca,
        nginx_dump_text=nginx_text, nginx_t_exit_code=0,
    )


def test_derived_mapping_matches_standalone_client_contract(monkeypatch):
    preview = _candidate()
    catalog = preview["candidate_catalog"]
    monkeypatch.setattr(client, "_fetch_json", lambda *_a, **_kw: catalog)
    fetched = client._catalog("https://cache.example.invalid")
    assert fetched == catalog
    apt = fetched["repositories"][1]
    dnf = fetched["repositories"][0]
    assert client._classify_repository(
        {"urls": [apt["upstream"], apt["cache"]]}, fetched,
    ) == "supported"
    assert client._classify_repository(
        {"urls": [dnf["upstream"], dnf["cache"]]}, fetched,
    ) == "supported"
    assert client._classify_repository({
        "urls": [apt["upstream"], "https://foreign.example.invalid/"]
    }, fetched) == "unknown"
    assert preview["authorizes_catalog_publication"] is False


def test_disabled_route_is_not_usable_via_standalone_client(monkeypatch):
    preview = _candidate(disabled=("almalinux-baseos",))
    catalog = preview["candidate_catalog"]
    monkeypatch.setattr(client, "_fetch_json", lambda *_a, **_kw: catalog)
    fetched = client._catalog("https://cache.example.invalid")
    assert len(fetched["repositories"]) == 1
    assert client._classify_repository({
        "urls": ["https://mirror.example.invalid/almalinux/10/BaseOS/x86_64/os/"]
    }, fetched) == "unknown"
    assert preview["installed_catalog_publication_verified"] is False


@pytest.mark.parametrize("build", [preview, strict_preview])
@pytest.mark.parametrize("scheme,host,port,listener", [
    ("https", "Mirror", "", "cache"),
    ("https", "mirror", ":0443", "cache"),
    ("https", "mirror", ":08443", "cache"),
    ("HtTpS", "mirror", "", "cache"),
    ("https", "mirror", "", "Cache"),
])
def test_candidate_refuses_url_spelling_rejected_by_standalone_client(
    build, scheme, host, port, listener,
):
    source = doc()
    upstream = f"{scheme}://{host}.example.invalid{port}/Apt/CaseSensitive/"
    source["repositories"][0]["upstream"]["base_url"] = upstream
    source["deployment"]["listen"]["hostname"] = f"{listener}.example.invalid"
    before = copy.deepcopy(source)
    incompatible = {"schema": 1, "repositories": [{
        "upstream": upstream,
        "cache": f"https://{listener}.example.invalid/__repocache/repos/debian-trixie-main/",
    }]}
    with pytest.raises(client.ClientError, match=r"^Invalid catalog URL$"):
        client._validate_catalog("https://cache.example.invalid", incompatible)
    with pytest.raises(
        DerivedCatalogCandidateError, match=r"^CATALOG_CANDIDATE_CLIENT_URL_INVALID$",
    ):
        build(source)
    assert source == before


@pytest.mark.parametrize("build", [preview, strict_preview])
@pytest.mark.parametrize("upstream_port,listen_port", [
    ("", 443), (":443", 443), (":8443", 8444),
])
def test_candidate_preserves_canonical_urls_and_omits_disabled_url_spelling(
    build, upstream_port, listen_port,
):
    source = doc(active=("debian-trixie-main",))
    upstream = f"https://mirror.example.invalid{upstream_port}/Apt/CaseSensitive/"
    source["repositories"][0]["upstream"]["base_url"] = upstream
    source["repositories"][1]["upstream"]["base_url"] = (
        "https://Mirror.example.invalid:0443/almalinux/10/BaseOS/x86_64/os/"
    )
    source["deployment"]["listen"]["https_port"] = listen_port
    before = copy.deepcopy(source)
    origin = "https://cache.example.invalid"
    if listen_port != 443:
        origin += f":{listen_port}"
    result = build(source)
    expected = {"schema": 1, "repositories": [{
        "upstream": upstream,
        "cache": origin + "/__repocache/repos/debian-trixie-main/",
    }]}
    assert result["candidate_catalog"] == expected
    assert client._validate_catalog(origin, result["candidate_catalog"]) == expected
    assert all(value is False for key, value in result.items()
               if key.startswith("authorizes_"))
    assert source == before


@pytest.mark.parametrize("build,render_dump", [
    (preview, dump), (strict_preview, https_dump),
])
def test_malformed_url_still_fails_install_validation(build, render_dump):
    source = doc()
    raw = render_dump(source)
    source["repositories"][0]["upstream"]["base_url"] = (
        "https://mirror.example.invalid:bad/Apt/"
    )
    before = copy.deepcopy(source)
    with pytest.raises(
        DerivedCatalogCandidateError, match=r"^CATALOG_CANDIDATE_RENDER_INVALID$",
    ):
        build(source, raw=raw)
    assert source == before


@pytest.mark.parametrize("build", [preview, strict_preview])
@pytest.mark.parametrize("listener,port", [(443, ""), (443, ":443"), (8443, ":8443")])
@pytest.mark.parametrize("index", [0, 1])
def test_active_catalog_refuses_cache_as_its_own_upstream(build, listener, port, index):
    source = doc()
    source["deployment"]["listen"].update(hostname="mirror.example.invalid", https_port=listener)
    for i, row in enumerate(source["repositories"]):
        authority = "mirror.example.invalid" + (port if i == index else ":9443")
        row["upstream"]["base_url"] = f"https://{authority}/origin-{i}/"
    before = copy.deepcopy(source)
    with pytest.raises(DerivedCatalogCandidateError, match="UPSTREAM_IS_CACHE_ORIGIN"):
        build(source)
    assert source == before
    # Disabled entries cannot invalidate the remaining distinct-port route.
    source["repositories"][index]["desired_state"] = "disabled"
    result = build(source)
    assert result["authorizes_catalog_publication"] is False
    catalog = result["candidate_catalog"]
    assert len(catalog["repositories"]) == 1
    other = source["repositories"][1 - index]
    origin = "https://mirror.example.invalid" + ("" if listener == 443 else ":8443")
    shape = client.preview_native_client_catalog_route(
        origin, catalog, upstream=other["upstream"]["base_url"], repository_id=other["id"],
    )
    assert shape["authorizes_source_write"] is False
