"""Deterministic, non-activating NGINX pin *fragments* for issue #28.

The upstream blocks and candidate cache-zone declarations belong in the
managed http{} context; the locations belong in its dedicated server{}. These fragments
are NOT a complete server configuration and MUST NOT be installed or
advertised until the protected transaction, native capability and
ownership gates have passed. No hostname-based runtime resolution.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from repocache.server_install_v1 import ID, _layout_identity, _path, validate_install_document
from repocache.server_upstream_address_preflight_v1 import (
    inspect_upstream_address_snapshot,
)


class PinnedNginxError(ValueError):
    """Unsafe render intent; error text never includes untrusted values."""


def render_pinned_upstream_fragments(
    document: dict[str, Any],
    *,
    repository_id: str,
    candidate_pins_by_host: dict[str, list[str]],
    ca_bundle_path: str,
    native_min_free_supported: bool = False,
    cache_bypass_for_recovery: bool = False,
) -> dict[str, Any]:
    """Build minimal stock-NGINX HTTP/server fragments without I/O.

    Caller supplied IPs and repository state are NOT authenticated. Rendering
    is not proof of trustworthy DNS answers, safe activation or real traffic.
    """
    if type(native_min_free_supported) is not bool:
        raise PinnedNginxError("native min_free capability: invalid")
    if type(cache_bypass_for_recovery) is not bool:
        raise PinnedNginxError("cache bypass recovery: invalid")
    if (type(repository_id) is not str or len(repository_id) > 48
            or ID.fullmatch(repository_id) is None):
        raise PinnedNginxError("repository_id: invalid")
    try:
        doc = validate_install_document(document, for_apply=True)
        if type(ca_bundle_path) is not str or len(ca_bundle_path) > 2048:
            raise PinnedNginxError("CA reference: invalid")
        _path(ca_bundle_path, "CA reference")
        # NGINX directives are not shell commands: semicolons, quotes and
        # whitespace still permit configuration injection if not rejected.
        if re.fullmatch(r"/[A-Za-z0-9_./+-]+", ca_bundle_path, re.ASCII) is None:
            raise PinnedNginxError("CA reference: unsafe syntax")
        # install-v1 accepts canonical filesystem paths that may still contain
        # NGINX directive delimiters, variables or whitespace. cache_root is
        # inserted unquoted into proxy_cache_path, so check the exact token
        # syntax independently before rendering any candidate bytes.
        cache_root = doc["deployment"]["paths"]["cache_root"]
        if re.fullmatch(r"/[A-Za-z0-9_./+-]+", cache_root, re.ASCII) is None:
            raise PinnedNginxError("cache root: unsafe NGINX token")
        inspect_upstream_address_snapshot(
            doc, repository_id=repository_id,
            answers_by_host=candidate_pins_by_host,
        )
    except (ValueError, TypeError):
        raise PinnedNginxError("render: invalid repository, CA or pin set") from None

    matches = [r for r in doc["repositories"] if r.get("id") == repository_id]
    if len(matches) != 1 or matches[0]["desired_state"] != "active":
        raise PinnedNginxError("repository: not active or unallocated")

    repo = matches[0]
    try:
        upstream_url = urlsplit(repo["upstream"]["base_url"])
        hostname = upstream_url.hostname
        # The closed input validator rejects URL userinfo, non-HTTPS,
        # encoded syntax, omitted canonical slash, and unauthorized hosts.
        if (not hostname or upstream_url.scheme != "https"
                or hostname not in {h.lower() for h in repo["upstream"]["allowed_hosts"]}):
            raise ValueError("invalid origin")
        if re.fullmatch(r"/[A-Za-z0-9_./+~-]*", upstream_url.path, re.ASCII) is None:
            raise ValueError("NGINX-unsafe origin path")
        port = upstream_url.port or 443
        ip_set = {k.lower(): v for k, v in candidate_pins_by_host.items()}[hostname]
        addresses = sorted(
            {ipaddress.ip_address(raw) for raw in ip_set},
            key=lambda ip: (ip.version, int(ip)),
        )
    except (KeyError, TypeError, ValueError):
        raise PinnedNginxError("render: upstream address mismatch") from None

    group = f"repocache_pin_{repository_id.replace('-', '_')}"
    route = f"/__repocache/repos/{repository_id}/"
    host_header = hostname if port == 443 else f"{hostname}:{port}"
    reject_name = f"@repocache_redirect_denied_{repository_id.replace('-', '_')}"
    # No variables, interpolation or URL-supplied NGINX syntax are accepted.
    # Strictly validated requested per-repository policy. This is NOT
    # proof of filesystem ownership, NGINX runtime support or activation.
    global_cache = doc["deployment"]["cache_policy"]["global"]
    overrides = repo.get("cache_overrides", {})
    inactive_seconds = overrides.get(
        "inactive_seconds", global_cache["inactive_seconds"]
    )
    max_size_bytes = overrides.get(
        "max_size_bytes", global_cache["max_size_bytes"]
    )
    cache_directory = (
        doc["deployment"]["paths"]["cache_root"] + "/" + repository_id
    )
    cache_zone = "repocache_cache_" + repository_id.replace("-", "_")
    # Native 'min_free' is emitted ONLY on an explicitly selected candidate
    # for a binary that the caller separately probes with nginx -t.
    # This bool is caller data, not proof of OS/runtime capability or any
    # authorization to activate the candidate.
    min_free = (
        f" min_free={doc['deployment']['cache_policy']['disk_pressure']['critical_free_bytes']}"
        if native_min_free_supported else ""
    )
    upstream = [
        f"proxy_cache_path {cache_directory} levels=1:2 "
        f"keys_zone={cache_zone}:1m inactive={inactive_seconds}s "
        f"max_size={max_size_bytes}{min_free} use_temp_path=off;",
        f"upstream {group} {{",
    ]
    for ip in addresses:
        numeric = f"[{ip}]" if ip.version == 6 else str(ip)
        upstream.append(f"    server {numeric}:{port};")
    upstream.append("}")

    # Match the raw request target so query strings, escapes and normalized
    # aliases cannot acquire a cache entry. Mutable release manifests and
    # indexes always go upstream, including while the origin is unavailable.
    segment = r"[A-Za-z0-9][A-Za-z0-9._+~-]*"
    if repo["kind"] == "apt":
        payload = rf"pool/(?:{segment}/)+{segment}\.deb"
        index = rf"dists/(?:{segment}/)+by-hash/SHA256/[0-9a-f]{{64}}"
    else:
        payload = rf"(?:Packages/(?:{segment}/)*)?{segment}\.rpm"
        index = r"repodata/[0-9a-f]{64}-(?:primary|filelists|other)\.xml\.(?:gz|xz|zst)"
    # Stock 64-byte variable hash buckets also need space for bookkeeping.
    # A full automatic or 48-character ID does not fit after the prefix.
    suffix = hashlib.sha256(repository_id.encode("ascii")).hexdigest()[:32]
    bypass = "$rc_bypass_" + suffix
    no_store = "$rc_no_store_" + suffix
    # Only ordinary unconditional requests participate. Any supplied value
    # (including the literal "0") in one of these fields forces pass-through.
    conditional = (
        "authorization", "cookie", "range", "if_range", "cache_control",
        "pragma", "if_modified_since", "if_unmodified_since", "if_match",
        "if_none_match", "accept_language", "content_length", "transfer_encoding",
    )
    request_fields = "".join("$http_" + header for header in conditional)
    upstream.extend([
        f'map "$request_uri|$http_accept|$http_accept_encoding|{request_fields}" {bypass} {{',
        "    default 1;",
        f'    "~^{route}(?:{payload}|{index})[|](?:[*]/[*])?[|](?:identity)?[|]$" 0;',
        "}",
    ])
    # Require explicit public freshness. The narrow response allowlist
    # excludes stale extensions, partial/variant responses and control
    # headers, while stock NGINX still applies its own cache rules.
    exclusions = (
        "vary", "set_cookie", "content_range", "content_encoding", "age",
        "x_accel_expires", "pragma", "www_authenticate",
    )
    response_fields = "".join("$upstream_http_" + field for field in exclusions)
    # NGINX 1.26 measures max-age from receipt. Admit relative freshness
    # only when Date equals the current UTC second and no Age was supplied.
    # In a non-UTC worker the relative form conservatively passes through.
    response = (f"$upstream_status|$upstream_http_cache_control|{response_fields}|$upstream_http_expires"
                "|$upstream_http_date|$time_local")
    fresh_date = (r"[A-Za-z]{3}, ([0-9]{2}) ([A-Za-z]{3}) ([0-9]{4}) "
                  r"([0-9]{2}:[0-9]{2}:[0-9]{2}) GMT[|]\1/\2/\3:\4 [+]0000")
    # Cache-Control public plus a single absolute Expires is also safe:
    # NGINX parses the timestamp and rejects missing, invalid or past dates.
    http_date = r"[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9:]{8} GMT"
    upstream.extend([
        f'map "{response}" {no_store} {{',
        "    default 1;",
        f'    "~*^200[|]public[|][|]{http_date}[|]{http_date}[|][^|]+$" 0;',
        f'    "~*^200[|]public, *max-age=[1-9][0-9]{{0,7}}[|][|][|]{fresh_date}$" 0;',
        "}",
    ])
    identity = [repository_id, repo["kind"], hostname, port, upstream_url.path,
                _layout_identity(repo["kind"], repo["layout"]),
                sorted(h.lower() for h in repo["upstream"]["allowed_hosts"]),
                ca_bundle_path, [str(ip) for ip in addresses]]
    namespace = hashlib.sha256(json.dumps(
        identity, sort_keys=True, separators=(",", ":"),
    ).encode("ascii")).hexdigest()
    # Limit what the public origin can vary on. Conditional/range requests
    # retain their native headers even when NGINX cache handling is enabled.
    forwarded = (
        "Accept", "Accept-Encoding", "Accept-Language", "Authorization", "Cookie",
        "Cache-Control", "Pragma", "Range", "If-Range", "If-Modified-Since",
        "If-Unmodified-Since", "If-Match", "If-None-Match", "User-Agent",
    )
    location = [
        f"location ^~ {route} {{",
        "    limit_except GET HEAD { deny all; }",
        f"    proxy_cache {'off' if cache_bypass_for_recovery else cache_zone};",
        "    proxy_cache_methods GET HEAD;",
        "    proxy_cache_lock on;",
        "    proxy_buffering on;",
        f'    proxy_cache_key "r1|{namespace}|$request_uri|$http_accept|$http_accept_encoding|$http_user_agent";',
        f"    proxy_cache_bypass {bypass};",
        f"    proxy_no_cache {bypass} {no_store};",
        "    proxy_cache_use_stale off;",
        "    proxy_pass_request_headers off;",
        *[f"    proxy_set_header {header} $http_{header.lower().replace('-', '_')};"
          for header in forwarded],
        f"    proxy_pass https://{group}{upstream_url.path};",
        f"    proxy_set_header Host {host_header};",
        f"    proxy_ssl_name {hostname};",
        "    proxy_ssl_server_name on;",
        "    proxy_ssl_verify on;",
        "    proxy_ssl_verify_depth 3;",
        f"    proxy_ssl_trusted_certificate {ca_bundle_path};",
        "    proxy_redirect off;",
        # A malicious upstream can request an *internal* NGINX redirect
        # independently of HTTP 3xx via X-Accel-Redirect. Never let a
        # remote repository select another location in the server block.
        "    proxy_ignore_headers X-Accel-Redirect;",
        "    proxy_hide_header X-Accel-Redirect;",
        # Do not forward a redirect response to a package manager which
        # could follow it to an unapproved host, bypassing this proxy.
        "    proxy_intercept_errors on;",
        f"    error_page 301 302 303 307 308 =502 {reject_name};",
        "    proxy_connect_timeout 10s;",
        "    proxy_read_timeout 60s;",
        "}",
        f"location {reject_name} {{",
        "    internal;",
        "    return 502;",
        "}",
    ]
    return {
        "schema_version": 1,
        "status": "RENDER_CANDIDATE_ONLY",
        "repository_id": repository_id,
        "http_upstream_fragment": "\n".join(upstream) + "\n",
        "server_location_fragment": "\n".join(location) + "\n",
        "pin_count": len(addresses),
        "native_min_free_candidate_emitted": native_min_free_supported,
        "cache_bypass_recovery_candidate_emitted": cache_bypass_for_recovery,
        "native_min_free_supported_verified": False,
        "requires_nginx_t_and_activation": True,
        "trusted_state_provenance_verified": False,
        "runtime_destination_enforcement_verified": False,
        "authorizes_nginx_activation": False,
        "authorizes_catalog_publication": False,
    }
