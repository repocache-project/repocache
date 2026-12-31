#!/usr/bin/env python3
"""Read-only REPOCACHE client for inventory, diagnostics and safe exports.

The client never modifies APT/DNF sources and never enables server-side
submissions implicitly. Only explicit local JSON exports are supported here.
"""
from __future__ import annotations

import argparse
import configparser
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import stat
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler

CONFIG_FILE = Path("/etc/repocache-client/config.json")
MAX_CATALOG_BYTES = 512_000
_MAX_TRUST_PEM_BYTES = 65_536


class ClientError(ValueError):
    """Invalid client inputs or an unavailable untrusted upstream."""


def _server(value: str) -> str:
    try:
        p = urlsplit(value)
        port = p.port
    except ValueError as exc:
        raise ClientError("Invalid server address") from exc
    if (p.scheme != "https" or not p.hostname or p.username is not None
            or p.password is not None or p.path not in ("", "/")
            or p.query or p.fragment or port == 0 or p.netloc.endswith(":")
            or any(ord(char) < 33 or ord(char) > 126 for char in value)
            or "\\" in value or "%" in value
            or "?" in value or "#" in value):
        raise ClientError("Server must be a canonical HTTPS origin")
    hostname = p.hostname
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        labels = hostname.split(".")
        numeric = re.compile(r"(?:[0-9]+|0[xX][0-9A-Fa-f]+)\Z", re.ASCII)
        dns_label = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
        if (len(hostname) > 253 or len(labels) < 2
                or all(numeric.fullmatch(label) for label in labels)
                or any(not dns_label.fullmatch(label) for label in labels)):
            raise ClientError("Server must be a canonical HTTPS origin")
    # urlsplit().hostname normalizes case and brackets. Require the bytes
    # selected by an operator or installed client config to be the same
    # canonical TLS authority subsequently used for catalog provenance.
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        normalized_host = hostname.lower()
    else:
        normalized_host = str(ip)
    authority = ("[" + normalized_host + "]"
                 if ":" in normalized_host else normalized_host)
    if port is not None:
        authority += ":" + str(port)
    if p.netloc != authority:
        raise ClientError("Server must be a canonical HTTPS origin")
    return value.rstrip("/")


def _installed_server_config(root: Path) -> str:
    """Read a bounded, inode-pinned installed origin; never trust path links.

    An explicit --server bypasses this optional lookup entirely. Root-owned
    files remain readable by an unprivileged client, but neither a symlinked
    parent, an attacker-owned/multi-linked file nor a mutable config can
    silently choose the future active catalog origin.
    """
    flags = (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
             | getattr(os, "O_CLOEXEC", 0))
    file_flags = (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                  | getattr(os, "O_CLOEXEC", 0))
    opened = []
    try:
        directory = os.open(root, flags)
        opened.append(directory)
        permitted_owners = {0, os.geteuid()}
        for part in ("etc", "repocache-client"):
            parent = os.fstat(directory)
            if (not stat.S_ISDIR(parent.st_mode)
                    or parent.st_uid not in permitted_owners
                    or parent.st_mode & 0o022):
                raise ClientError("Unsafe installed client configuration")
            directory = os.open(part, flags, dir_fd=directory)
            opened.append(directory)
        parent = os.fstat(directory)
        if (not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid not in permitted_owners
                or parent.st_mode & 0o022):
            raise ClientError("Unsafe installed client configuration")
        source = os.open("config.json", file_flags, dir_fd=directory)
        opened.append(source)
        before = os.fstat(source)
        named = os.stat("config.json", dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid not in permitted_owners
                or before.st_mode & 0o022
                or not 1 <= before.st_size <= 4096):
            raise ClientError("Unsafe installed client configuration")
        payload = os.read(source, 4097)
        after = os.fstat(source)
        current = os.stat("config.json", dir_fd=directory, follow_symlinks=False)
        identity = lambda info: (
            info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns,
        )
        if (len(payload) != before.st_size
                or identity(before) != identity(after)
                or identity(before) != identity(named)
                or identity(before) != identity(current)):
            raise ClientError("Installed client configuration changed")
        def unique_config_pairs(pairs):
            doc = {}
            for key, value in pairs:
                if key in doc:
                    raise ClientError("Invalid installed client configuration")
                doc[key] = value
            return doc
        config = json.loads(payload.decode("utf-8"),
                            object_pairs_hook=unique_config_pairs)
        if (type(config) is not dict or set(config) != {"server"}
                or type(config["server"]) is not str):
            raise ClientError("Invalid installed client configuration")
        return config["server"]
    except FileNotFoundError:
        # A missing installation is not automatic discovery authority.
        return ""
    except (OSError, ValueError, UnicodeError):
        raise ClientError("Unsafe installed client configuration") from None
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def _safe_url(value: str) -> str:
    try:
        p = urlsplit(value.strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            return "[non-HTTP upstream]"
        host = p.hostname
        if ":" in host:
            host = "[" + host + "]"
        if p.port:
            host += ":" + str(p.port)
        return urlunsplit((p.scheme, host, p.path, "", ""))
    except ValueError:
        return "[invalid upstream]"


def _url_host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _same_https_origin(url: str, server: str) -> bool:
    """Require the same HTTPS scheme, hostname and effective port."""
    try:
        candidate, trusted = urlsplit(url), urlsplit(server)
        return bool(candidate.scheme == trusted.scheme == "https"
                    and candidate.hostname and candidate.hostname == trusted.hostname
                    and (443 if candidate.port is None else candidate.port)
                    == (443 if trusted.port is None else trusted.port)
                    and candidate.username is None and candidate.password is None)
    except ValueError:
        return False


def _distro(root: Path) -> dict[str, str]:
    try:
        lines = (root / "etc/os-release").read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    output = {}
    for line in lines:
        if "=" in line and not line.startswith("#"):
            name, value = line.split("=", 1)
            if name in {"ID", "VERSION_ID", "PRETTY_NAME"}:
                output[name] = value.strip().strip('"').strip("'")
    return output


def _source_identity_uri(raw: str) -> str:
    """Ignore credentials and URL parameters in discovery identities."""
    if raw.startswith("mirror+file:"):
        uri = urlsplit(raw)
        return "mirror+file:" + uri.path
    return _safe_url(raw)


def _discovery_id(root: Path, path: Path, kind: str, fields: tuple) -> str:
    """Deterministic read-only ID, NOT an immutable managed repository ID."""
    relative_path = path.relative_to(root).as_posix()
    payload = json.dumps(
        ["discovery-v1", relative_path, kind, fields],
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")
    prefix = "dnf" if kind == "dnf" else "apt"
    return prefix + "-" + hashlib.sha256(payload).hexdigest()[:24]


def _mark_identity_conflicts(repositories: list[dict]) -> list[dict]:
    occurrences: dict[str, int] = {}
    for repo in repositories:
        identity = repo.get("id")
        if identity:
            occurrences[identity] = occurrences.get(identity, 0) + 1
    for repo in repositories:
        repo["identity_conflict"] = occurrences.get(repo.get("id", ""), 0) > 1
    return repositories


def _needs_private_handling(value: str) -> bool:
    """Reject ambiguous URLs from cache planning without exposing credentials."""
    try:
        uri = urlsplit(value.strip())
        return bool(uri.username is not None or uri.password is not None
                    or uri.query or uri.fragment)
    except ValueError:
        return True


def _repo(name: str, kind: str, urls: list[str], path: Path,
          server: str, enabled: bool = True, *,
          auth_hint: bool = False, weak_integrity: bool = False,
          indirect_mirror: bool = False, discovery_id: str | None = None) -> dict:
    safe = list(dict.fromkeys(_safe_url(item) for item in urls if item.strip()))
    via = [_same_https_origin(url, server) for url in safe]
    route = "mixed" if any(via) and not all(via) else (
        "repocache" if via and all(via) else "direct"
    )
    result = {"name": name, "type": kind, "urls": safe,
              "source": str(path), "enabled": enabled, "route": route,
              "requires_auth_review": auth_hint or any(
                  _needs_private_handling(url) for url in urls),
              "weak_integrity": weak_integrity,
              "indirect_mirror": indirect_mirror}
    if discovery_id is not None:
        result["id"] = discovery_id
    return result


def _expand_mirror(uri: str, root: Path) -> list[str]:
    if not uri.startswith("mirror+file:"):
        return [uri]
    p = urlsplit(uri)
    if p.query or p.fragment or not p.path.startswith("/etc/apt/mirrors/"):
        return [uri]
    parent = root / "etc/apt/mirrors"
    path = root / p.path.lstrip("/")
    if (path.is_symlink() or not path.is_file() or
            path.resolve().parent != parent.resolve()):
        return [uri]
    try:
        if path.stat().st_size > 65536:
            return [uri]
        urls = [ln.split()[0] for ln in path.read_text().splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")]
        return urls[:30] or [uri]
    except OSError:
        return [uri]


def _apt_sources(root: Path, server: str) -> list[dict]:
    candidates = [root / "etc/apt/sources.list"]
    directory = root / "etc/apt/sources.list.d"
    if directory.is_dir():
        candidates.extend(sorted(directory.glob("*.list")))
        candidates.extend(sorted(directory.glob("*.sources")))
    repos = []
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if path.suffix == ".sources":
            for number, stanza in enumerate(re.split(r"\n\s*\n", source), 1):
                props: dict[str, str] = {}
                previous = ""
                for line in stanza.splitlines():
                    if line.startswith((" ", "\t")) and previous:
                        props[previous] += " " + line.strip()
                    elif ":" in line and not line.lstrip().startswith("#"):
                        key, val = line.split(":", 1)
                        previous = key.lower().strip()
                        props[previous] = val.strip()
                if props.get("types") and props.get("uris"):
                    urls = [u for uri in props["uris"].split()
                            for u in _expand_mirror(uri, root)]
                    weak = (props.get("trusted", "").lower() == "yes"
                            or props.get("allow-insecure", "").lower() == "yes"
                            or props.get("allow-weak", "").lower() == "yes")
                    identity = _discovery_id(root, path, "apt-deb822", (
                        tuple(sorted(props["types"].split())),
                        tuple(sorted(_source_identity_uri(uri)
                                     for uri in props["uris"].split())),
                        tuple(sorted(props.get("suites", "").split())),
                        tuple(sorted(props.get("components", "").split())),
                        tuple(sorted(props.get("architectures", "").split())),
                    ))
                    repos.append(_repo(f"{path.name}:{number}", "apt-deb822",
                                       urls, path, server,
                                       props.get("enabled", "yes").lower() != "no",
                                       weak_integrity=weak, discovery_id=identity))
            continue
        for number, line in enumerate(source.splitlines(), 1):
            match = re.match(
                r"^\s*(deb|deb-src)\s+(?:\[([^\]]+)\]\s+)?(\S+)\s+(\S+)(?:\s+([^#]*))?",
                line)
            if match:
                options = match.group(2) or ""
                weak = bool(re.search(
                    r"(?i)(?:^|\s)(?:trusted|allow-insecure|allow-weak)\s*=\s*yes(?:\s|$)",
                    options))
                architectures = tuple(sorted(
                    token for token in options.split()
                    if token.startswith(("arch=", "arch+=", "arch-="))))
                identity = _discovery_id(root, path, "apt-list", (
                    match.group(1), _source_identity_uri(match.group(3)),
                    match.group(4),
                    tuple(sorted((match.group(5) or "").split())),
                    architectures,
                ))
                repos.append(_repo(f"{path.name}:{number}", "apt-list",
                                   _expand_mirror(match.group(3), root), path, server,
                                   weak_integrity=weak, discovery_id=identity))
    return repos


def _dnf_sources(root: Path, server: str) -> list[dict]:
    directory = root / "etc/yum.repos.d"
    if not directory.is_dir():
        return []
    repos = []
    for path in sorted(directory.glob("*.repo")):
        if path.is_symlink() or not path.is_file():
            continue
        parser = configparser.RawConfigParser(interpolation=None, strict=False)
        try:
            parser.read(path, encoding="utf-8")
        except (OSError, configparser.Error):
            continue
        for section in parser.sections():
            val = parser[section]
            urls = [item for key in ("baseurl", "mirrorlist", "metalink")
                    for item in val.get(key, "").split()]
            auth_keys = ("username", "password", "proxy_username",
                         "proxy_password", "clientcert", "clientkey")
            auth_hint = any(val.get(key, "").strip() for key in auth_keys)
            weak = (val.get("gpgcheck", "1").lower() in ("0", "no", "false")
                    or val.get("sslverify", "1").lower() in ("0", "no", "false"))
            indirect = bool(val.get("mirrorlist", "").strip()
                            or val.get("metalink", "").strip())
            identity = _discovery_id(root, path, "dnf", (section,))
            repos.append(_repo(section, "dnf", urls, path, server,
                               val.get("enabled", "1").lower() not in ("0", "no", "false"),
                               auth_hint=auth_hint, weak_integrity=weak,
                               indirect_mirror=indirect, discovery_id=identity))
    return repos


def discover(root: Path, server: str) -> list[dict]:
    return _mark_identity_conflicts(
        _apt_sources(root, server) + _dnf_sources(root, server))


def _select_repositories(repositories: list[dict],
                         requested_ids: list[str] | None) -> list[dict]:
    """Filter an advisory plan with exact, unambiguous discovery IDs."""
    if not requested_ids:
        return repositories
    if len(requested_ids) > 100 or any(
        not re.fullmatch(r"(?:apt|dnf)-[0-9a-f]{24}", item)
        for item in requested_ids
    ):
        raise ClientError("Invalid repository selection")
    wanted = set(requested_ids)
    matched = [repo for repo in repositories if repo.get("id") in wanted]
    if {repo["id"] for repo in matched} != wanted:
        raise ClientError("Unknown repository ID")
    if any(repo.get("identity_conflict") for repo in matched):
        raise ClientError("Ambiguous repository ID; resolve duplicate sources")
    return matched


def _strict_catalog_pairs(pairs: list[tuple[str, object]]) -> dict:
    """Reject ambiguous duplicate JSON keys before catalog normalization."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ClientError("Duplicate catalog JSON field")
        result[key] = value
    return result


def _single_certificate_der(pem: bytes) -> bytes:
    if type(pem) is not bytes or not 1 <= len(pem) <= _MAX_TRUST_PEM_BYTES:
        raise ClientError("Invalid explicit TLS certificate material")
    envelope = re.fullmatch(
        rb"-----BEGIN CERTIFICATE-----\r?\n"
        rb"((?:[A-Za-z0-9+/=]+\r?\n)+)"
        rb"-----END CERTIFICATE-----(?:\r?\n)?",
        pem,
    )
    if envelope is None:
        raise ClientError("Invalid explicit TLS certificate material")
    encoded = b"".join(envelope[1].splitlines())
    try:
        der = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        raise ClientError("Invalid explicit TLS certificate material") from None
    if base64.b64encode(der) != encoded or len(der) < 2 or der[0] != 0x30:
        raise ClientError("Invalid explicit TLS certificate material")

    # cadata can consume multiple DER objects. Require one definite-length
    # DER SEQUENCE occupying the complete payload before calling OpenSSL.
    length = der[1]
    header = 2
    if length >= 0x80:
        width = length & 0x7f
        if width not in (1, 2) or len(der) < 2 + width or der[2] == 0:
            raise ClientError("Invalid explicit TLS certificate material")
        header += width
        length = int.from_bytes(der[2:header])
        if length < 0x80:
            raise ClientError("Invalid explicit TLS certificate material")
    if header + length != len(der):
        raise ClientError("Invalid explicit TLS certificate material")
    return der


def _explicit_tls_trust_context(
    certificate_pem: bytes, expected_sha256: str,
) -> ssl.SSLContext:
    """Preflight one public PEM certificate against a separately supplied digest.

    Accept up to 64 KiB of PEM and 64 lowercase hex digits (SHA-256 of DER).
    A match checks the selected bytes only. The caller must independently
    authenticate the fingerprint and select the intended HTTPS origin.
    Pass the result to the catalog TLS seam for native chain, validity and SAN
    checks. With a CA anchor, the digest does not pin the peer leaf. This
    offline helper does not enroll trust or verify a network connection.
    """
    if type(expected_sha256) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", expected_sha256,
    ):
        raise ClientError("Invalid explicit TLS SHA-256 fingerprint")
    der = _single_certificate_der(certificate_pem)
    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), expected_sha256):
        raise ClientError("Explicit TLS certificate fingerprint mismatch")

    # No default CA load, inherited key log, file paths or TLS connection.
    # A CA anchor authorizes native chain validation. A self-signed server
    # certificate can be selected directly where OpenSSL accepts that form.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if any(context.cert_store_stats().values()) or context.keylog_filename is not None:
        raise ClientError("Isolated explicit TLS trust is unavailable")
    context.hostname_checks_common_name = False
    try:
        context.load_verify_locations(cadata=der)
    except ssl.SSLError:
        raise ClientError("Invalid explicit TLS certificate material") from None
    store = context.cert_store_stats()
    if store["x509"] != 1 or store["crl"]:
        raise ClientError("Isolated explicit TLS trust is unavailable")
    return context


def _fetch_json(url: str, *, max_bytes: int, context: ssl.SSLContext | None = None):
    # Never follow redirects or allow ambient proxy settings to redirect a
    # versioned local server catalog to an untrusted HTTP(S) destination.
    # Standard OS CA validation and hostname checking remain compulsory.
    if context is not None and (context.verify_mode != ssl.CERT_REQUIRED
                                or not context.check_hostname):
        raise ClientError("Catalog TLS verification is required")
    req = Request(url, headers={"Accept": "application/json",
                                "User-Agent": "repocache-client/0.4"})
    opener = build_opener(ProxyHandler({}), _RejectRedirects(),
                          HTTPSHandler(context=(context if context is not None
                                                else ssl.create_default_context())))
    with opener.open(req, timeout=5) as response:
        if response.url != url or response.status != 200:
            raise ClientError("Catalog response origin or status is invalid")
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ClientError("Catalog too large")
    return json.loads(data.decode("utf-8"),
                      object_pairs_hook=_strict_catalog_pairs,
                      parse_constant=lambda _v: (_ for _ in ()).throw(
                          ClientError("Non-finite catalog value")))


def _catalog(server: str, *, context: ssl.SSLContext | None = None) -> dict:
    try:
        url = server + "/.well-known/repocache/catalog.json"
        if context is None:
            doc = _fetch_json(url, max_bytes=MAX_CATALOG_BYTES)
        else:
            doc = _fetch_json(url, max_bytes=MAX_CATALOG_BYTES, context=context)
    except (OSError, ValueError, RecursionError):
        raise ClientError("Catalog unavailable or invalid") from None
    return _validate_catalog(server, doc)


def _validate_catalog(server: str, doc: object) -> dict:
    """Validate the shared strict schema independently of the transport."""
    if (type(doc) is not dict or set(doc) != {"schema", "repositories"}
            or type(doc["schema"]) is not int or doc["schema"] != 1):
        raise ClientError("Unsupported catalog schema")
    items = doc["repositories"]
    if type(items) is not list or len(items) > 500:
        raise ClientError("Invalid catalog entries")
    verified = []
    upstreams: set[str] = set()
    cache_routes: set[str] = set()
    for mapping in items:
        if type(mapping) is not dict or set(mapping) != {"upstream", "cache"}:
            raise ClientError("Invalid catalog entry")
        source = mapping["upstream"]
        cache = mapping["cache"]
        if type(source) is not str or type(cache) is not str:
            raise ClientError("Missing catalog URLs")
        if (not source.startswith("https://") or not cache.startswith("https://")
                or _safe_url(source) != source or _safe_url(cache) != cache
                or not source.endswith("/") or not cache.endswith("/")
                or not _same_https_origin(cache, server)
                or re.fullmatch(
                    r"/(?:[A-Za-z0-9._~+-]+/)+",
                    urlsplit(cache).path, flags=re.ASCII,
                ) is None
                or any(part in (".", "..")
                       for part in urlsplit(cache).path.split("/"))):
            raise ClientError("Invalid catalog URL")
        if source in upstreams or cache in cache_routes:
            raise ClientError("Ambiguous catalog repository mapping")
        upstreams.add(source)
        cache_routes.add(cache)
        verified.append({"upstream": source, "cache": cache})
    return {"schema": 1, "repositories": verified}


def _mapped(repo: dict, catalog: dict) -> bool:
    return any(url == item["upstream"].rstrip("/") or url.startswith(item["upstream"])
               for url in repo.get("urls", []) for item in catalog["repositories"])


def _classify_repository(repo: dict, catalog: dict | None) -> str:
    urls = repo.get("urls", [])
    if not urls or any(not isinstance(url, str)
                       or not url.startswith(("http://", "https://"))
                       or not _url_host(url) for url in urls):
        return "invalid"
    if catalog is None:
        return "unavailable"
    prefixes = [u for item in catalog["repositories"]
                for u in (item["upstream"], item["cache"])]
    return ("supported" if all(any(url == pre.rstrip("/") or url.startswith(pre)
                                   for pre in prefixes) for url in urls)
            else "unknown")


def _compatibility_summary(repos: list[dict]) -> dict[str, int]:
    return {status: sum(r.get("compatibility") == status for r in repos)
            for status in ("supported", "unknown", "unavailable", "invalid")}


def _sync_plan(repos: list[dict], catalog: dict) -> dict:
    """Prepare an advisory, read-only plan. Never authorize package-source writes.

    All seemingly supported sources still need native fallback, signing-policy
    and repository-scoped TLS verification before they can be eligible for apply.
    """
    planned = []
    counts: dict[str, int] = {}
    for repo in repos:
        supported = _mapped(repo, catalog)
        if not repo.get("enabled", True):
            status, reason = "skipped", "disabled-locally"
        elif repo.get("identity_conflict"):
            status, reason = "blocked", "ambiguous-discovery-identity"
        elif repo.get("requires_auth_review"):
            status, reason = "blocked", "credentials-or-parameterized-url"
        elif repo.get("weak_integrity"):
            status, reason = "blocked", "weak-package-or-transport-verification"
        elif repo.get("type") not in ("apt-list", "apt-deb822", "dnf"):
            status, reason = "blocked", "unsupported-repository-format"
        elif _classify_repository(repo, catalog) == "invalid":
            status, reason = "blocked", "invalid-or-unsupported-source"
        elif repo.get("indirect_mirror"):
            status, reason = "review", "native-mirror-indirection-not-verified"
        elif repo.get("route") == "repocache":
            status, reason = "blocked", "cache-only-no-fallback-evidence"
        elif repo.get("route") == "mixed":
            status, reason = "review", "existing-cache-fallback-not-verified"
        elif not supported:
            status, reason = "skipped", "not-in-active-catalog"
        elif _classify_repository(repo, catalog) != "supported":
            status, reason = "blocked", "unapproved-additional-upstreams"
        else:
            status, reason = "candidate", "native-fallback-and-trust-not-verified"
        counts[status] = counts.get(status, 0) + 1
        planned.append(dict(repo, supported=supported, plan={
            "status": status, "reason": reason, "action": "none",
            "apply_eligible": False,
        }))
    return {"repositories": planned, "plan_summary": counts,
            "dry_run": True, "planned_changes": 0}


def _fallback_check(repos: list[dict]) -> dict:
    """Do not confuse a mixed URL configuration with native failover proof.

    Native APT/DNF fallback requires exact-format, authenticated on-host
    evidence, never mere source inspection or a synthetic metadata probe.
    """
    cached = [repo for repo in repos if repo.get("enabled", True)
              and repo.get("route") != "direct"]
    return {
        "name": "fallback", "ok": not cached, "required": False,
        "detail": (
            "Not applicable: no enabled REPOCACHE-routed sources"
            if not cached else
            "NOT VERIFIED: configured cache/upstream URLs do not prove "
            "native APT/DNF failover or authenticated package fallback"
        ),
    }


# The standalone client cannot import the server resolver. Keep the same
# bounded worker pattern, with a fixed interpreter and no inherited inputs.
_DIAGNOSTIC_DNS = """
import json, socket, sys
host, port = json.load(sys.stdin)
answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
if not 1 <= len(answers) <= 32:
    sys.exit(1)
json.dump([record[4] for record in answers], sys.stdout)
"""


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _diagnostic_addresses(host: str, port: int, deadline: float) -> list:
    # Never spawn a privileged resolver. In this case libc can outlast the
    # budget, but a late response must still fail before any connection.
    if (os.geteuid() == 0 or os.geteuid() != os.getuid()
            or os.getegid() == 0 or os.getegid() != os.getgid()
            or 0 in os.getgroups()):
        answers = [r[4] for r in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    else:
        _remaining(deadline)
        with subprocess.Popen(
            ["/usr/bin/python3", "-ISB", "-c", _DIAGNOSTIC_DNS],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            close_fds=True, cwd="/", env={"LC_ALL": "C"}, start_new_session=True,
        ) as proc:
            try:
                reply, _ = proc.communicate(
                    json.dumps([host, port]).encode("ascii"), timeout=_remaining(deadline))
            finally:
                # The context manager waits, so kill before leaving on timeout.
                if proc.returncode is None:
                    proc.kill()
        if proc.returncode or len(reply) > 16384:
            raise OSError
        answers = json.loads(reply)
        if not isinstance(answers, list) or len(answers) > 32:
            raise OSError
    if not answers:
        raise OSError

    # Only numeric endpoints for the configured port may reach connect().
    addresses = []
    for address in answers:
        if (not isinstance(address, (list, tuple)) or len(address) not in (2, 4)
                or type(address[1]) is not int or address[1] != port
                or not isinstance(address[0], str)):
            raise OSError
        if len(address) == 4 and (
                type(address[2]) is not int or address[2] != 0
                or type(address[3]) is not int or not 0 <= address[3] <= 0xFFFFFFFF):
            raise OSError
        family = socket.AF_INET if len(address) == 2 else socket.AF_INET6
        socket.inet_pton(family, address[0])
        addresses.append((family, tuple(address)))
    _remaining(deadline)
    return addresses


def _diagnostic_tls(host: str, addresses: list, deadline: float) -> None:
    for index, (family, address) in enumerate(addresses):
        _remaining(deadline)
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        with sock:
            try:
                # Share the remaining TCP wait among untried addresses.
                # A quick refusal leaves its unused time for the next one.
                sock.settimeout(_remaining(deadline) / (len(addresses) - index))
                sock.connect(address)
            except OSError:
                continue
            # As before, only TCP failures can advance to another address.
            # A TLS failure is final. Always verify the original authority.
            _remaining(deadline)
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=host,
                                     do_handshake_on_connect=False) as tls:
                tls.settimeout(_remaining(deadline))
                tls.do_handshake()
                _remaining(deadline)
                return
    raise OSError


def _connectivity(server: str) -> list[dict]:
    p = urlsplit(server)
    host, port = p.hostname or "", p.port or 443
    deadline = time.monotonic() + 4
    try:
        addresses = _diagnostic_addresses(host, port, deadline)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return [{"name": "dns", "ok": False, "detail": "DNS resolution failed"}]
    checks = [{"name": "dns", "ok": True, "detail": "Resolved"}]
    try:
        _diagnostic_tls(host, addresses, deadline)
        checks.append({"name": "https", "ok": True, "detail": "TLS and certificate valid"})
    except OSError:
        checks.append({"name": "https", "ok": False, "detail": "TLS connection failed"})
    return checks


def _payload(distro: dict, repos: list[dict], server: str) -> dict:
    seen = set()
    out = []
    for repo in repos:
        if not repo["enabled"] or repo["route"] == "repocache":
            continue
        for url in repo["urls"]:
            pair = (repo["type"], url)
            if (url.startswith(("http://", "https://"))
                    and _url_host(url) != _url_host(server) and pair not in seen):
                seen.add(pair)
                out.append({"type": repo["type"], "url": url})
    return {"schema": 1, "os": {"id": distro.get("ID", ""),
                                "version": distro.get("VERSION_ID", "")},
            "repositories": out}


class RemoteSubmissionError(ClientError):
    """Submission refusal: stable symbolic reason, CLI v1 numeric status 2."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.error_code = code
        self.exit_code = 2


def _submission_credential(path: Path) -> tuple[str, bytes]:
    """Read a local, non-symlinked 0600 file without exposing its contents."""
    try:
        st = path.lstat()
        parent = path.parent.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077
                or st.st_uid not in {0, os.geteuid()} or st.st_size > 4096
                or not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o022):
            raise ClientError("Credential file ownership or permissions are unsafe")
        # Validate the inode actually opened, not only a pre-open lstat:
        # an attacker might replace the file between those operations.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            actual = os.fstat(stream.fileno())
            if (not stat.S_ISREG(actual.st_mode) or actual.st_mode & 0o077
                    or actual.st_uid not in {0, os.geteuid()}
                    or actual.st_size > 4096
                    or (actual.st_dev, actual.st_ino) != (st.st_dev, st.st_ino)):
                raise ClientError("Credential file changed or is unsafe")
            raw = stream.read(4097)
        cfg = json.loads(raw.decode("utf-8"))
        if not isinstance(cfg, dict) or set(cfg) != {"key_id", "secret"}:
            raise ClientError("Invalid submission credential format")
        key_id, encoded = cfg["key_id"], cfg["secret"]
        if (not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key_id)
                or not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", encoded)):
            raise ClientError("Invalid submission credential format")
        secret = base64.urlsafe_b64decode(encoded + "=")
        if (len(secret) != 32 or base64.urlsafe_b64encode(secret).decode().rstrip("=")
                != encoded):
            raise ClientError("Invalid submission credential format")
        return key_id, secret
    except (OSError, ValueError, UnicodeError) as exc:
        if isinstance(exc, ClientError):
            raise
        raise ClientError("Cannot read a valid protected submission credential") from None


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        # Never replay credentials, request bodies or signatures to any URL.
        return None


def _send_submission(server: str, payload: dict, credential: Path) -> dict:
    """Explicit HTTPS-only one-shot submission; never follow redirects."""
    key_id, secret = _submission_credential(credential)
    if not payload["repositories"]:
        raise ClientError("No eligible repositories to submit")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("ascii")
    if not 0 < len(raw) <= 65536:
        raise ClientError("Submission exceeds the maximum size")
    timestamp = str(int(time.time()))
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
    target = server + "/v1/repository-submissions"
    canonical = (f"repocache-v1\nPOST\n/v1/repository-submissions\n{timestamp}\n{nonce}\n"
                 f"{hashlib.sha256(raw).hexdigest()}").encode("ascii")
    signature = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    request = Request(target, data=raw, method="POST", headers={
        "Content-Type": "application/json",
        "X-Repocache-Key-Id": key_id,
        "X-Repocache-Timestamp": timestamp,
        "X-Repocache-Nonce": nonce,
        "X-Repocache-Signature": signature,
    })
    # No ambient proxy, no redirected Authorization/HMAC headers, standard TLS
    # validation and hostname checking from the OS trust store.
    opener = build_opener(ProxyHandler({}), _RejectRedirects(),
                          HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=8) as response:
            if response.status != 202:
                raise RemoteSubmissionError("Submission not accepted", "SUBMISSION_REJECTED")
            answer = response.read(2049)
            if len(answer) > 2048:
                raise RemoteSubmissionError("Oversized submission response", "SUBMISSION_REJECTED")
            doc = json.loads(answer.decode("utf-8"))
            ident = doc.get("proposal_id") if isinstance(doc, dict) else None
            if (not isinstance(ident, str) or
                    not re.fullmatch(r"[a-f0-9]{32}", ident)):
                raise RemoteSubmissionError("Invalid submission response", "SUBMISSION_REJECTED")
            return {"ok": True, "status": "pending", "proposal_id": ident}
    except HTTPError as exc:
        # Ignore untrusted response text and headers; 3xx cannot be followed.
        if exc.code in (401, 403):
            raise RemoteSubmissionError("Submission authentication failed", "AUTHENTICATION_REQUIRED") from None
        if exc.code == 429:
            raise RemoteSubmissionError("Submission rate limit exceeded", "RATE_LIMITED") from None
        raise RemoteSubmissionError("Submission endpoint rejected request", "SUBMISSION_REJECTED") from None
    except (URLError, TimeoutError, OSError):
        raise RemoteSubmissionError("Submission endpoint unavailable or TLS failed", "OFFLINE") from None
    except (UnicodeError, ValueError, TypeError):
        raise RemoteSubmissionError("Invalid submission response", "SUBMISSION_REJECTED") from None


def _output(data: dict, json_mode: bool, *, show_ids: bool = False) -> None:
    if json_mode:
        document = {"schema_version": 1, "ok": True, **data}
        print(json.dumps(document, indent=2))
        return
    for item in data.get("checks", []):
        print(("OK" if item["ok"] else "WARN") + " " + item["name"] + ": " + item["detail"])
    for repo in data.get("repositories", []):
        plan = repo.get("plan")
        detail = (plan["status"] + " (" + plan["reason"] + ")"
                  if plan else repo.get("support", repo["route"]))
        row = repo["name"] + " " + detail + " " + ", ".join(repo.get("urls", []))
        # Keep terminal controls in local section names and URLs from
        # obscuring another row or its copyable discovery ID.
        if not row.isprintable():
            row = ascii(row)
        if show_ids and repo.get("id"):
            if not repo.get("enabled", True):
                row += "  [disabled]"
            if repo.get("identity_conflict"):
                row += "  [ambiguous]"
            row += "  ID " + repo["id"]
        print(row)
    if "note" in data:
        print(data["note"])


def _common_options(parser: argparse.ArgumentParser, *, nested: bool = False) -> None:
    """Allow globals at every command depth without erasing parent values."""
    defaults = {"default": argparse.SUPPRESS} if nested else {}
    parser.add_argument("--server", **defaults)
    parser.add_argument("--json", action="store_true", **defaults)


class _SyntaxError(ValueError):
    """Client parser error handled before filesystem, APT or DNF access."""


class _ClientParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _SyntaxError(message)


def _json_failure(code: str, message: str, *, exit_code: int | None = None) -> None:
    result = {"schema_version": 1, "ok": False,
              "error": {"code": code, "message": message}}
    if exit_code is not None:
        result["exit_code"] = exit_code
    print(json.dumps(result))


def build_parser() -> argparse.ArgumentParser:
    """Register the approved client command grammar in one auditable place."""
    parser = _ClientParser(prog="repocache-client")
    _common_options(parser)
    cmds = parser.add_subparsers(dest="command", required=True,
                                     parser_class=_ClientParser)
    check = cmds.add_parser("check")
    _common_options(check, nested=True)
    repos_cmd = cmds.add_parser("repos", aliases=["repo"])
    _common_options(repos_cmd, nested=True)
    actions = repos_cmd.add_subparsers(dest="action", parser_class=_ClientParser)
    listing = actions.add_parser("list", aliases=["ls"])
    _common_options(listing, nested=True)
    submit = actions.add_parser("submit")
    _common_options(submit, nested=True)
    submit.add_argument("--output", type=Path)
    submit.add_argument("--token-file", type=Path)
    submit.add_argument("--send", action="store_true", help="Explicit authenticated pending-only HTTPS submission")
    sync = actions.add_parser("sync")
    _common_options(sync, nested=True)
    sync.add_argument("--apply", action="store_true")
    sync.add_argument("--repo", action="append", metavar="ID",
                      help="Filter read-only plan by exact discovery ID (repeatable)")
    return parser


def run(argv: list[str] | None = None, root: Path = Path("/")) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(arguments)
    except _SyntaxError as exc:
        if "--json" in arguments:
            _json_failure("INVALID_ARGUMENT", str(exc))
        else:
            print("ERROR [INVALID_ARGUMENT]: " + str(exc), file=sys.stderr)
        return 2
    if args.command in {"repos", "repo"} and args.action is None:
        # Do not consult the network or local package manager for object help.
        repos_action = next(action for action in parser._actions
                            if isinstance(action, argparse._SubParsersAction))
        repos_action.choices["repos"].print_help()
        return 0
    try:
        # A disabled privileged apply must fail without reading local source
        # state, installed config, DNS or a remote catalog. Operator consent
        # alone cannot cross the absent root-helper trust boundary.
        if args.command in {"repos", "repo"} and getattr(args, "action", None) == "sync":
            if args.apply:
                raise ClientError("Applying changes is disabled until reviewed")
        # An explicit origin does not consult a possibly malformed installed
        # config. Without --server, trust only the bounded root-owned file.
        selected_server = (args.server if args.server is not None
                           else _installed_server_config(root))
        if not selected_server:
            raise ClientError("Server must be explicitly configured using --server or config.json")
        server = _server(selected_server)
        repos = discover(root, server)
        distro = _distro(root)
        if args.command == "check":
            checks = _connectivity(server)
            catalog = None
            if checks and all(c["ok"] for c in checks):
                try:
                    catalog = _catalog(server)
                    checks.append({"name": "catalog", "ok": True, "detail": "Available"})
                except ClientError:
                    checks.append({"name": "catalog", "ok": False, "required": False,
                                   "detail": "Catalog unavailable"})
            else:
                checks.append({"name": "catalog", "ok": False, "required": False,
                               "detail": "Skipped"})
            for repo in repos:
                repo["compatibility"] = _classify_repository(repo, catalog)
                repo["support"] = ("via REPOCACHE" if repo["route"] == "repocache"
                                   else "supported (not synced)" if catalog and _mapped(repo, catalog)
                                   else "unconfirmed (catalog unavailable)" if catalog is None
                                   else "not supported by catalog")
                if repo["compatibility"] == "invalid":
                    repo["support"] = "invalid repository URL"
            checks.append(_fallback_check(repos))
            bad = any(r["enabled"] and r["compatibility"] == "invalid" for r in repos)
            code = 1 if not all(c["ok"] for c in checks if c.get("required", True)) else 3 if bad else 0
            result = {"ok": code == 0, "os": distro, "server": server,
                      "checks": checks, "repositories": repos,
                      "compatibility_summary": _compatibility_summary(repos),
                      "exit_code": code}
            if code:
                result["error"] = {
                    "code": "REPOSITORY_INVALID" if code == 3
                    else "REQUIRED_CHECK_FAILED",
                    "message": ("An enabled repository is invalid." if code == 3
                                else "A required connectivity check failed."),
                }
            _output(result, args.json)
            return code
        if args.action in {"list", "ls"}:
            _output({"os": distro, "server": server, "repositories": repos},
                    args.json, show_ids=True)
            return 0
        if args.action == "submit":
            payload = _payload(distro, repos, server)
            if args.send:
                if args.output or not args.token_file:
                    raise ClientError("Explicit --send requires --token-file and forbids --output")
                result = _send_submission(server, payload, args.token_file)
                if args.json:
                    _output(result, True)
                else:
                    print("Submission accepted as pending: " + result["proposal_id"])
                return 0
            if args.output and not args.token_file:
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, indent=2)
                    handle.write("\n")
                _output({"note": "Request exported", "count": len(payload["repositories"])}, args.json)
                return 0
            raise ClientError("Remote submission is not enabled; use --output FILE")
        if args.action == "sync":
            selected = _select_repositories(repos, args.repo)
            catalog = _catalog(server)
            plan = _sync_plan(selected, catalog)
            _output({"server": server, **plan,
                     "note": "DRY RUN: advisory only; native fallback and trust not verified. "
                             "No APT/DNF configuration was changed."}, args.json, show_ids=True)
            return 0
        raise ClientError("Unknown command")
    except RemoteSubmissionError as exc:
        if args.json:
            _json_failure(exc.error_code, str(exc), exit_code=exc.exit_code)
        else:
            print("ERROR: " + str(exc), file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, ClientError) as exc:
        if args.json:
            _json_failure("OPERATION_FAILED", str(exc))
        else:
            print("ERROR: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(run())



_NATIVE_CACHE_PATH = re.compile(
    r"/__repocache/repos/([a-z][a-z0-9-]{0,47})/\Z",
    re.ASCII,
)


def preview_native_client_catalog_route(
    server: str, catalog: dict, *,
    upstream: str, repository_id: str,
) -> dict:
    """Reject arbitrary same-origin catalog paths before future source apply.

    This is a pure *shape* check for the v0.6 managed route namespace, not
    authentication of a remote catalog, installed server, operator consent,
    publisher signature or APT/DNF source writer. Never invoke this function
    as an authorization decision without those separate mandatory checks.
    Historical read-only _catalog() mappings deliberately remain untouched.
    """
    if (type(repository_id) is not str or not 1 <= len(repository_id) <= 48
            or _NATIVE_CACHE_PATH.fullmatch(
                "/__repocache/repos/" + repository_id + "/"
            ) is None):
        raise ClientError("Native catalog repository ID is invalid")
    if (type(server) is not str or len(server) > 2048
            or type(upstream) is not str or len(upstream) > 4096):
        raise ClientError("Native catalog origin or upstream is invalid")
    try:
        origin = _server(server)
        if (not upstream.startswith("https://")
                or _safe_url(upstream) != upstream
                or not upstream.endswith("/")):
            raise ValueError("invalid upstream")
    except (ClientError, ValueError, TypeError):
        raise ClientError("Native catalog origin or upstream is invalid") from None
    if (type(catalog) is not dict or set(catalog) != {"schema", "repositories"}
            or type(catalog.get("schema")) is not int or catalog["schema"] != 1
            or type(catalog["repositories"]) is not list
            or len(catalog["repositories"]) > 500):
        raise ClientError("Native catalog schema is invalid")
    expected_path = "/__repocache/repos/" + repository_id + "/"
    exact_count = 0
    observed_sources: set[str] = set()
    observed_cache: set[str] = set()
    for mapping in catalog["repositories"]:
        if (type(mapping) is not dict
                or set(mapping) != {"upstream", "cache"}
                or type(mapping["upstream"]) is not str
                or type(mapping["cache"]) is not str
                or len(mapping["upstream"]) > 4096
                or len(mapping["cache"]) > 4096):
            raise ClientError("Native catalog mapping is invalid")
        source, cache = mapping["upstream"], mapping["cache"]
        try:
            if (not source.startswith("https://")
                    or not cache.startswith("https://")
                    or _safe_url(source) != source
                    or _safe_url(cache) != cache
                    or not source.endswith("/") or not cache.endswith("/")
                    or not _same_https_origin(cache, origin)
                    or _NATIVE_CACHE_PATH.fullmatch(urlsplit(cache).path)
                       is None):
                raise ValueError("invalid route")
        except (ValueError, TypeError, ClientError):
            raise ClientError("Native catalog route is invalid") from None
        if source in observed_sources or cache in observed_cache:
            raise ClientError("Native catalog mapping is ambiguous")
        observed_sources.add(source)
        observed_cache.add(cache)
        match = _NATIVE_CACHE_PATH.fullmatch(urlsplit(cache).path)
        assert match is not None
        if source == upstream:
            # The compiler requires canonical IP literals. An expanded IPv6
            # spelling must not turn a single origin into two apparent ones.
            authority = urlsplit(source).netloc
            if authority.startswith("["):
                _server("https://" + authority)
            if _same_https_origin(source, origin):
                raise ClientError("Native catalog fallback origin is invalid")
            if match.group(1) != repository_id:
                raise ClientError("Native catalog route ID mismatch")
            exact_count += 1
        elif match.group(1) == repository_id:
            raise ClientError("Native catalog route ID collision")
    if exact_count != 1:
        raise ClientError("Native catalog approved route is unavailable")
    return {
        "schema_version": 1,
        "status": "NATIVE_CATALOG_ROUTE_SHAPE_ONLY",
        "repository_id": repository_id,
        "read_only_mapping_observed": True,
        "catalog_publisher_authenticated": False,
        "native_operator_approval_verified": False,
        "source_file_ownership_verified": False,
        "native_fallback_verified": False,
        "authorizes_source_write": False,
    }
