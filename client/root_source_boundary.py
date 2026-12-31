"""Fixed root-owned client approval/transaction validation boundary.

This module is intentionally NOT installed or called by repocache-client.
Internal approval issuance writes only private immutable consent records.
No commit, restore, recover, source changes or root escalation exist.
Native validation re-fetches the active catalog from the root-owned
installed origin using explicit system CA trust. Real APT/DNF exclusion,
SELinux and durable multi-file source transactions remain open (#24).
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import ssl
import sys
from urllib.parse import urlsplit
from pathlib import Path
from typing import Iterator

import repocache_client as client
import native_fallback_plan as fallback
import source_preflight as pre
import source_entry_boundaries as entries
import source_metadata_lab as metadata

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
REG = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
MAX_MANIFEST = 4096
MARKER = ".repocache-root-boundary-test"
MAGIC = b"REPOCACHE_PRIVATE_ROOT_BOUNDARY_TEST_V1\n"
IDENT = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
MANIFEST_FIELDS = frozenset({
    "schema", "id", "source", "source_sha256", "entry_sha256",
    "upstream", "cache", "route_sha256",
})
SOURCE_IDENTITY_FIELDS = frozenset({
    "device", "inode", "uid", "gid", "mode", "size", "mtime_ns", "ctime_ns",
})


class BoundaryRefused(RuntimeError):
    """Protected state, source or approval failed closed."""


class BoundaryBusy(BoundaryRefused):
    """Another operation holds the exclusive client transaction lock."""


def _read_pinned(directory_fd: int, name: str, max_size: int,
                 *, owner: int = 0, mode: int = 0o600) -> bytes:
    """Read protected regular single-link bytes; verify stable inode identity."""
    try:
        fd = os.open(name, REG, dir_fd=directory_fd)
    except OSError as exc:
        raise BoundaryRefused("Missing or unsafe protected state") from exc
    try:
        before = os.fstat(fd)
        try:
            pointed = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as exc:
            raise BoundaryRefused("Protected state pathname changed") from exc
        if (not stat.S_ISREG(before.st_mode)
                or before.st_uid != owner or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != mode
                or before.st_size > max_size
                or (before.st_dev, before.st_ino) !=
                   (pointed.st_dev, pointed.st_ino)):
            raise BoundaryRefused("Unsafe protected state inode")
        body = os.read(fd, max_size + 1)
        after = os.fstat(fd)
        try:
            pointed = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as exc:
            raise BoundaryRefused("Protected state pathname changed") from exc
        if (len(body) > max_size
                or (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, before.st_ctime_ns) !=
                   (after.st_dev, after.st_ino, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns)
                or (after.st_dev, after.st_ino) !=
                   (pointed.st_dev, pointed.st_ino)):
            raise BoundaryRefused("Protected state changed during read")
        try:
            metadata.private_state_attributes(fd)
        except (OSError, pre.PreflightError) as exc:
            raise BoundaryRefused("Cannot inspect protected state attributes") from exc
        return body
    finally:
        os.close(fd)


def _checked_directory(fd: int, owner: int, *, private: bool) -> None:
    record = os.fstat(fd)
    mode = stat.S_IMODE(record.st_mode)
    if (not stat.S_ISDIR(record.st_mode) or record.st_uid != owner
            or (mode != 0o700 if private else bool(mode & 0o022))):
        raise BoundaryRefused("Unsafe protected directory")


@contextlib.contextmanager
def _root(root: Path) -> Iterator[tuple[int, int]]:
    """Resolve only fixed trusted dirs, no user paths/redirects."""
    if os.geteuid() != 0:
        raise BoundaryRefused("Root OS authorization required")
    root = Path(root)
    if not root.is_absolute() or ".." in root.parts:
        raise BoundaryRefused("Invalid protected inspection root")
    if root != Path("/"):
        # Privilege cannot be overridden via command-line, environment or
        # a symlinked private fixture. This is test-only and still root-only.
        if (root in (Path("/tmp"), Path("/var/tmp"))
                or not any(p in (Path("/tmp"), Path("/var/tmp"))
                           for p in root.parents)
                or root.resolve(strict=True) != root):
            raise BoundaryRefused("Private test root refused")
    try:
        fd = os.open(root, DIR)
    except OSError as exc:
        raise BoundaryRefused("Protected root unavailable") from exc
    try:
        _checked_directory(fd, 0, private=root != Path("/"))
        if root != Path("/"):
            if _read_pinned(fd, MARKER, len(MAGIC)) != MAGIC:
                raise BoundaryRefused("Invalid private test marker")
        yield fd, 0
    finally:
        os.close(fd)


def bootstrap_protected_state(*, _test_root: Path | None = None) -> dict:
    """Prepare only the fixed client registry and its non-replaceable lock.

    Internal installer prerequisite, never dispatched by the public client or
    helper parser. The authenticated installer must verify its candidate
    before calling this. No source, config, approval or journal is written.
    Retry after a directory-only interruption is safe; an absent lock beside
    existing records is a conflict and is never silently recreated.
    """
    if os.getresuid() != (0, 0, 0):
        raise BoundaryRefused("Root OS authorization required")
    root = Path("/") if _test_root is None else Path(_test_root)
    try:
        with _native_metadata_scope(root), _root(root) as (root_fd, owner), contextlib.ExitStack() as stack:
            current = root_fd
            witnesses = []
            for component, private in (("var", False), ("lib", False),
                                       ("repocache-client", True), ("approved-entries", True)):
                if private:
                    try:
                        os.mkdir(component, mode=0o700, dir_fd=current)
                        os.fsync(current)
                    except FileExistsError:
                        pass
                child = os.open(component, DIR, dir_fd=current)
                stack.callback(os.close, child)
                _checked_directory(child, owner, private=private)
                if os.fstat(child).st_gid != 0:
                    raise BoundaryRefused("Protected client directory group refused")
                if private:
                    metadata.private_state_attributes(child)
                witnesses.append((current, component, child, private))
                current = child

            def recheck():
                for parent, component, child, private in witnesses:
                    _checked_directory(child, owner, private=private)
                    actual = os.fstat(child)
                    named = os.stat(component, dir_fd=parent, follow_symlinks=False)
                    if actual.st_gid != 0 or (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino):
                        raise BoundaryRefused("Protected client directory identity changed")
                    if private:
                        metadata.private_state_attributes(child)

            recheck()
            try:
                os.stat(".transaction.lock", dir_fd=current, follow_symlinks=False)
            except FileNotFoundError:
                # Do not recover a lost lock over an existing transaction.
                with os.scandir(current) as listing:
                    if next(listing, None) is not None:
                        raise BoundaryRefused("Missing registry lock with existing state")
                recheck()
                fd = os.open(".transaction.lock", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=current)
                try:
                    metadata.private_state_attributes(fd)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(current)
                result = "created"
            else:
                result = "unchanged"
            # Verify the same lock identity/ownership and that it is idle;
            # never truncate, replace or clear an existing lock.
            with _exclusive_lock(current, owner):
                recheck()
                os.fsync(current)
            return {"status": result, "protected_state_ready": True,
                    "write_eligible": False}
    except (OSError, pre.PreflightError, ValueError) as exc:
        raise BoundaryRefused("Protected client state bootstrap refused") from exc


@contextlib.contextmanager
def _state(root: Path) -> Iterator[tuple[int, int]]:
    """Read preprovisioned root-owned state; never mkdir/touch."""
    with _root(root) as (root_fd, owner), contextlib.ExitStack() as stack:
        current = root_fd
        witnesses = []
        try:
            for component, private in (
                ("var", False), ("lib", False),
                ("repocache-client", True),
                ("approved-entries", True),
            ):
                child = os.open(component, DIR, dir_fd=current)
                stack.callback(os.close, child)
                witnesses.append((current, component, child, private))
                current = child

            def recheck() -> None:
                for parent, component, child, private in witnesses:
                    _checked_directory(child, owner, private=private)
                    actual = os.fstat(child)
                    named = os.stat(component, dir_fd=parent, follow_symlinks=False)
                    if (actual.st_gid != 0 or
                            (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino)):
                        raise BoundaryRefused("Protected client directory identity refused")
                    if private:
                        metadata.private_state_attributes(child)

            recheck()
            yield current, owner
            recheck()
        except (OSError, pre.PreflightError) as exc:
            raise BoundaryRefused("Protected client state refused") from exc


@contextlib.contextmanager
def _exclusive_lock(state_fd: int, owner: int) -> Iterator[None]:
    """Acquire an existing root-owned lock inode without creating it."""
    try:
        fd = os.open(".transaction.lock", os.O_RDWR | os.O_NOFOLLOW |
                     os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=state_fd)
    except OSError as exc:
        raise BoundaryRefused("Protected transaction lock missing") from exc
    try:
        info = os.fstat(fd)
        named = os.stat(".transaction.lock", dir_fd=state_fd,
                        follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or info.st_gid != 0 or info.st_size != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
            raise BoundaryRefused("Unsafe transaction lock inode")
        try:
            metadata.private_state_attributes(fd)
        except (OSError, pre.PreflightError) as exc:
            raise BoundaryRefused("Cannot inspect transaction lock attributes") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as exc:
            raise BoundaryBusy("Protected transaction already locked") from exc
        try:
            # Verify the named lock is still the one we hold.
            later = os.stat(".transaction.lock", dir_fd=state_fd,
                            follow_symlinks=False)
            if (later.st_dev, later.st_ino) != (info.st_dev, info.st_ino):
                raise BoundaryRefused("Transaction lock name changed")
            yield
            current = os.fstat(fd)
            named = os.stat(".transaction.lock", dir_fd=state_fd,
                            follow_symlinks=False)
            if ((current.st_dev, current.st_ino, current.st_mode, current.st_uid,
                 current.st_nlink, current.st_ctime_ns) !=
                (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                 info.st_nlink, info.st_ctime_ns)
                    or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)):
                raise BoundaryRefused("Transaction lock drift")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _no_duplicate_fields(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise BoundaryRefused("Duplicate approval field")
        obj[key] = value
    return obj


def _manifest(state_fd: int, ident: str, *, pending: bool = False) -> dict:
    if not isinstance(ident, str) or not IDENT.fullmatch(ident):
        raise BoundaryRefused("Invalid protected candidate identifier")
    name = ("pending-" if pending else "candidate-") + ident + ".json"
    raw = _read_pinned(state_fd, name, MAX_MANIFEST)
    return _decode_manifest(raw, ident, pending=pending)


def _decode_manifest(raw: bytes, ident: str, *, pending: bool = False) -> dict:
    """Strictly decode either the pinned file or a protected journal snapshot."""
    if (type(raw) is not bytes or not 0 < len(raw) <= MAX_MANIFEST
            or type(ident) is not str or not IDENT.fullmatch(ident)):
        raise BoundaryRefused("Invalid protected manifest input")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_fields)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BoundaryRefused("Malformed protected approval") from exc
    if type(obj) is not dict or type(obj.get("schema")) is not int:
        raise BoundaryRefused("Protected approval schema refused")
    schema = obj["schema"]
    fields = (MANIFEST_FIELDS if schema == 1 else
              MANIFEST_FIELDS | {"source_identity"})
    if schema == 3:
        fields |= {"source_attributes_sha256"}
    if (schema not in (1, 2, 3) or (pending and schema == 1)
            or set(obj) != fields
            or type(obj["id"]) is not str or obj["id"] != ident
            or type(obj["source"]) is not str
            or not pre.SOURCE_PATH.fullmatch(obj["source"])
            or obj["source"].startswith("etc/apt/mirrors/")
            or any(type(obj[k]) is not str or not DIGEST.fullmatch(obj[k])
                   for k in ("source_sha256", "entry_sha256", "route_sha256"))
            or any(type(obj[k]) is not str for k in ("upstream", "cache"))):
        raise BoundaryRefused("Protected approval schema refused")
    if schema == 3 and (type(obj["source_attributes_sha256"]) is not str
                        or not DIGEST.fullmatch(obj["source_attributes_sha256"])):
        raise BoundaryRefused("Protected source attribute digest refused")
    if schema in (2, 3):
        identity = obj["source_identity"]
        if (type(identity) is not dict or set(identity) != SOURCE_IDENTITY_FIELDS
                or any(type(value) is not int for value in identity.values())
                or identity["uid"] != 0 or identity["inode"] <= 0
                or not 0 <= identity["size"] <= pre.MAX_SOURCE_BYTES
                or identity["mode"] not in (0o600, 0o640, 0o644)):
            raise BoundaryRefused("Protected source identity refused")
    return obj


def _source_bytes(root: Path, relative: str, observed: dict, *,
                  attrs_out: list | None = None) -> bytes:
    """Read exact allowlisted source through stable anchored file descriptors."""
    fd = None
    try:
        fd = os.open(root, DIR)
        _checked_directory(fd, 0, private=root != Path("/"))
        for component in relative.split("/")[:-1]:
            child = os.open(component, DIR, dir_fd=fd)
            try:
                _checked_directory(child, 0, private=False)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        leaf = relative.rsplit("/", 1)[-1]
        source_fd = os.open(leaf, REG, dir_fd=fd)
        try:
            before = os.fstat(source_fd)
            named = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) & 0o022
                    or (before.st_dev, before.st_ino) !=
                       (named.st_dev, named.st_ino)
                    or before.st_dev != observed["device"]
                    or before.st_ino != observed["inode"]
                    or before.st_mtime_ns != observed["mtime_ns"]
                    or before.st_ctime_ns != observed["ctime_ns"]
                    or before.st_size > pre.MAX_SOURCE_BYTES):
                raise BoundaryRefused("Protected source baseline changed")
            captured = None
            if attrs_out is not None:
                identity, captured = metadata._metadata(source_fd)
                if identity != {key: observed[key] for key in SOURCE_IDENTITY_FIELDS}:
                    raise BoundaryRefused("Source metadata identity changed")
            raw = os.read(source_fd, pre.MAX_SOURCE_BYTES + 1)
            if attrs_out is not None:
                if metadata._metadata(source_fd) != (identity, captured):
                    raise BoundaryRefused("Source attributes changed during read")
                attrs_out.extend(captured)
            after = os.fstat(source_fd)
            named = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            if (len(raw) > pre.MAX_SOURCE_BYTES
                    or hashlib.sha256(raw).hexdigest() != observed["sha256"]
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_ctime_ns, before.st_mtime_ns) !=
                       (after.st_dev, after.st_ino, after.st_size,
                        after.st_ctime_ns, after.st_mtime_ns)
                    or (after.st_dev, after.st_ino) !=
                       (named.st_dev, named.st_ino)):
                raise BoundaryRefused("Source changed during protected inspection")
            return raw
        finally:
            os.close(source_fd)
    except OSError as exc:
        raise BoundaryRefused("Unsafe protected source path") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _native_tls_context() -> ssl.SSLContext:
    """Use only the target OS's CA bundle, never inherited SSL/proxy settings.

    Explicit SSLContext construction avoids create_default_context's ambient
    SSL_CERT_FILE, SSL_CERT_DIR and SSLKEYLOGFILE behavior. Private CA support
    remains unavailable for this privileged boundary until separately proven.
    """
    if os.getresuid() != (0, 0, 0) or os.uname().machine != "x86_64":
        raise BoundaryRefused("Native root authorization required")
    distro = client._distro(Path("/"))
    identity = (distro.get("ID"), distro.get("VERSION_ID", "").split(".")[0])
    bundles = {
        ("debian", "13"): "/etc/ssl/certs/ca-certificates.crt",
        ("almalinux", "10"): "/etc/pki/tls/certs/ca-bundle.crt",
    }
    bundle = bundles.get(identity)
    if bundle is None:
        raise BoundaryRefused("Unsupported native client target")
    # Resolve normal distro CA symlinks to a root-owned, non-writable file.
    # Inspect every resolved parent; never load a caller-selected trust path.
    try:
        resolved = Path(bundle).resolve(strict=True)
        for parent in resolved.parents:
            info = parent.stat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022):
                raise BoundaryRefused("Unsafe native CA directory")
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or not 0 < info.st_size <= 8 * 1024 * 1024):
            raise BoundaryRefused("Unsafe native CA bundle")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(resolved))
        return context
    except (OSError, ValueError, RuntimeError) as exc:
        raise BoundaryRefused("Native CA trust unavailable") from exc


def _current_route(record: dict, root: Path) -> str:
    """Revalidate exact UC-45 approval against a newly fetched active catalog.

    Only the protected installed origin is consulted. A legacy route, prefix
    match, changed URI, unavailable catalog or changed origin cannot satisfy
    this check. The return value is local evidence, not a write capability.
    """
    if os.getresuid() != (0, 0, 0):
        raise BoundaryRefused("Native root authorization required")
    try:
        server = client._server(client._installed_server_config(root))
        cache = record["cache"]
        fallback.require_distinct_origins(record["upstream"], cache)
        path = urlsplit(cache).path
        if (not client._NATIVE_CACHE_PATH.fullmatch(path)
                or cache != server + path):
            raise BoundaryRefused("Exact native route does not match installed origin")
        catalog = client._catalog(server, context=_native_tls_context())
        if {"upstream": record["upstream"], "cache": cache} not in catalog["repositories"]:
            raise BoundaryRefused("Approved route is absent from current active catalog")
        if client._server(client._installed_server_config(root)) != server:
            raise BoundaryRefused("Installed origin changed during catalog validation")
        return server
    except (client.ClientError, OSError, ValueError, RecursionError) as exc:
        raise BoundaryRefused("Current authenticated catalog validation refused") from exc


def _validate_record(root: Path, state_fd: int, ident: str, record: dict,
                     *, pending: bool = False, current_catalog: bool = False):
    """Validate under the caller's protected client lock, never grant writes."""
    if hashlib.sha256(record["cache"].encode("utf-8")).hexdigest() != record["route_sha256"]:
        raise BoundaryRefused("Exact cache route approval is stale")
    if current_catalog and record["schema"] not in (2, 3):
        raise BoundaryRefused("Native approval requires bound source inode identity")
    try:
        before = pre.inspect_source(record["source"], root=root)
        if before["sha256"] != record["source_sha256"]:
            raise BoundaryRefused("Original source baseline does not match")
        if record["schema"] in (2, 3) and record["source_identity"] != {
                field: before[field] for field in SOURCE_IDENTITY_FIELDS}:
            raise BoundaryRefused("Approved source inode identity changed")
        attrs = [] if record["schema"] == 3 else None
        if before["extended_attributes_present"] and attrs is None:
            raise BoundaryRefused("Unreviewed source security metadata")
        raw = _source_bytes(root, record["source"], before, attrs_out=attrs)
        if attrs is not None and metadata.attribute_digest(tuple(attrs)) != record["source_attributes_sha256"]:
            raise BoundaryRefused("Approved source attributes changed")
        chunks = entries.boundaries(record["source"], raw)
        if len([x for x in chunks
                if x["sha256"] == record["entry_sha256"]
                and x["structure_subset_pass"]]) != 1:
            raise BoundaryRefused("Approved source entry not unique")
        proposal = fallback.compile_fallback(
            source=record["source"], original=raw,
            expected_source_sha256=record["source_sha256"],
            selected_entry_sha256=record["entry_sha256"],
            managed_id=ident, upstream=record["upstream"],
            cache=record["cache"])
        route_origin = _current_route(record, root) if current_catalog else None
        if _manifest(state_fd, ident, pending=pending) != record:
            raise BoundaryRefused("Protected approval changed during validation")
        if route_origin is not None and client._server(
                client._installed_server_config(root)) != route_origin:
            raise BoundaryRefused("Installed origin changed during validation")
        after = pre.inspect_source(record["source"], root=root)
        if before != after:
            raise BoundaryRefused("Source drift during protected validation")
    except (pre.PreflightError, entries.EntryRefused,
            fallback.FallbackRefused, OSError, ValueError) as exc:
        raise BoundaryRefused("Protected source validation refused") from exc
    return proposal, route_origin


def _rename_noreplace(state_fd: int, temporary: str, target: str) -> None:
    """Linux atomic publication without replacing an existing approval."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise BoundaryRefused("Atomic no-replace publication unavailable") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(state_fd, os.fsencode(temporary), state_fd,
              os.fsencode(target), 1) != 0:  # RENAME_NOREPLACE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _publish_approval(state_fd: int, ident: str, record: dict, *,
                      pending: bool = False) -> str:
    """Durably publish an immutable root-owned record, never replace consent.

    A crash before rename may leave a private unreferenced temporary file.
    Such a file is not an approval and is never automatically reused.
    A retry after rename revalidates the entire record before idempotence.
    """
    if not IDENT.fullmatch(ident) or record.get("id") != ident or record.get("schema") not in (2, 3):
        raise BoundaryRefused("Invalid protected approval publication")
    target = ("pending-" if pending else "candidate-") + ident + ".json"
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if not 0 < len(payload) <= MAX_MANIFEST:
        raise BoundaryRefused("Protected approval exceeds size limit")
    try:
        existing = os.stat(target, dir_fd=state_fd, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if _manifest(state_fd, ident, pending=pending) != record:
            raise BoundaryRefused("Existing protected record is immutable")
        os.fsync(state_fd)
        return "unchanged"

    temporary = ".approval-" + ident + "-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=state_fd)
    identity = None
    try:
        info = os.fstat(fd)
        identity = (info.st_dev, info.st_ino)
        if info.st_uid != 0 or info.st_nlink != 1:
            raise BoundaryRefused("Unsafe staged approval metadata")
        os.fchmod(fd, 0o600)
        metadata.initialize_exclusive_file_context(fd, state_fd, temporary, target)
        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise BoundaryRefused("Incomplete protected approval write")
            offset += written
        os.fsync(fd)
        named = os.stat(temporary, dir_fd=state_fd, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != identity:
            raise BoundaryRefused("Staged approval inode changed")
        try:
            _rename_noreplace(state_fd, temporary, target)
        except FileExistsError as exc:
            raise BoundaryRefused("Existing approval cannot be replaced") from exc
        os.fsync(state_fd)
        if _manifest(state_fd, ident, pending=pending) != record:
            raise BoundaryRefused("Published approval readback failed")
        return "prepared" if pending else "approved"
    finally:
        os.close(fd)
        try:
            named = os.stat(temporary, dir_fd=state_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if identity == (named.st_dev, named.st_ino):
                os.unlink(temporary, dir_fd=state_fd)
                os.fsync(state_fd)


def _native_source_paths(root: Path) -> tuple[str, ...]:
    """Enumerate only fixed, anchored package-manager directories, bounded."""
    distro = client._distro(root)
    identity = (distro.get("ID"), distro.get("VERSION_ID", "").split(".")[0])
    if identity not in {("debian", "13"), ("almalinux", "10")}:
        raise BoundaryRefused("Unsupported native client target")
    paths = []
    with _root(root) as (root_fd, owner), contextlib.ExitStack() as stack:
        def directory(parent: int, part: str, *, optional: bool = False):
            try:
                fd = os.open(part, DIR, dir_fd=parent)
            except FileNotFoundError:
                if optional:
                    return None
                raise
            stack.callback(os.close, fd)
            _checked_directory(fd, owner, private=False)
            return fd

        etc = directory(root_fd, "etc")
        if identity[0] == "debian":
            apt = directory(etc, "apt")
            try:
                os.stat("sources.list", dir_fd=apt, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                paths.append("etc/apt/sources.list")
            parent = directory(apt, "sources.list.d", optional=True)
            prefix = "etc/apt/sources.list.d/"
        else:
            parent = directory(etc, "yum.repos.d")
            prefix = "etc/yum.repos.d/"
        if parent is not None:
            with os.scandir(parent) as items:
                for count, item in enumerate(items, 1):
                    if count > 512:
                        raise BoundaryRefused("Native source directory capacity exceeded")
                    relative = prefix + item.name
                    if pre.SOURCE_PATH.fullmatch(relative):
                        paths.append(relative)
                        if len(paths) > 128:
                            raise BoundaryRefused("Native source inventory capacity exceeded")
    return tuple(sorted(paths))


def _select_source(root: Path, source_sha256: str, entry_sha256: str):
    """Resolve exact content selection independently of caller paths or URLs."""
    matches = []
    paths = _native_source_paths(root)
    for relative in paths:
        before = pre.inspect_source(relative, root=root)
        if before["sha256"] != source_sha256:
            continue
        if before["extended_attributes_present"] and not metadata.policy_active():
            raise BoundaryRefused("Unreviewed source security metadata")
        if before["mode"] not in (0o600, 0o640, 0o644):
            raise BoundaryRefused("Unsafe source ownership or mode")
        attrs = [] if metadata.policy_active() else None
        raw = _source_bytes(root, relative, before, attrs_out=attrs)
        _, chosen, selected = fallback._strict_source(
            relative, raw, source_sha256, entry_sha256)
        if chosen["kind"] in ("apt-list", "apt-deb822"):
            upstream, _, _ = fallback._apt_endpoint(selected, chosen["kind"])
        else:
            upstream, _ = fallback._dnf_endpoint(selected)
        fallback._canonical_https(upstream, allow_missing_slash=True)
        if pre.inspect_source(relative, root=root) != before:
            raise BoundaryRefused("Source changed during candidate selection")
        matches.append((relative, before, raw, upstream.rstrip("/") + "/", attrs))
        if len(matches) > 1:
            raise BoundaryRefused("Ambiguous source content selection")
    if len(matches) != 1:
        raise BoundaryRefused("Selected source entry unavailable")
    return paths, matches[0]


def _pending_records(state_fd: int) -> list[dict]:
    """Bound private inventory, ignore only known non-pending namespaces."""
    records = []
    with os.scandir(state_fd) as items:
        for count, item in enumerate(items, 1):
            if count > 512:
                raise BoundaryRefused("Protected registry capacity exceeded")
            if not item.name.startswith("pending-"):
                continue
            match = re.fullmatch(r"pending-([0-9a-f]{32})\.json", item.name)
            if not match:
                raise BoundaryRefused("Unrecognized pending record")
            records.append(_manifest(state_fd, match[1], pending=True))
            if len(records) > 128:
                raise BoundaryRefused("Pending candidate capacity exceeded")
    return records


@contextlib.contextmanager
def _native_metadata_scope(root: Path):
    try:
        if root == Path("/") and not metadata.policy_active():
            with metadata.native_metadata_scope(root):
                yield
        else:
            yield
    except (pre.PreflightError, OSError, ValueError) as exc:
        raise BoundaryRefused("Native metadata validation refused") from exc


def prepare_current_candidate(source_sha256: str, entry_sha256: str, *,
                              _test_root: Path | None = None) -> dict:
    """Internal root-only preparation; never accepts a path, URL or write recipe.

    A fresh authenticated exact mapping and bound source identity yield an
    immutable pending record, not approval. No installed CLI calls this.
    """
    if os.getresuid() != (0, 0, 0) or os.uname().machine != "x86_64":
        raise BoundaryRefused("Native root authorization required")
    if any(type(value) is not str or not DIGEST.fullmatch(value)
           for value in (source_sha256, entry_sha256)):
        raise BoundaryRefused("Invalid fixed source selection")
    root = Path("/") if _test_root is None else Path(_test_root)
    try:
        with _native_metadata_scope(root), _state(root) as (state_fd, owner):
            with _exclusive_lock(state_fd, owner):
                paths, selected = _select_source(root, source_sha256, entry_sha256)
                relative, before, raw, upstream, attrs = selected
                origin = client._server(client._installed_server_config(root))
                catalog = client._catalog(origin, context=_native_tls_context())
                mappings = [mapping for mapping in catalog["repositories"]
                            if mapping["upstream"] == upstream]
                if len(mappings) != 1:
                    raise BoundaryRefused("Selected upstream has no exact active mapping")
                cache = mappings[0]["cache"]
                route = urlsplit(cache).path
                if not client._NATIVE_CACHE_PATH.fullmatch(route) or cache != origin + route:
                    raise BoundaryRefused("Native active-only cache route required")
                candidate = {
                    "schema": 2, "source": relative,
                    "source_sha256": source_sha256, "entry_sha256": entry_sha256,
                    "source_identity": {key: before[key] for key in SOURCE_IDENTITY_FIELDS},
                    "upstream": upstream, "cache": cache,
                    "route_sha256": hashlib.sha256(cache.encode("ascii")).hexdigest(),
                }
                if attrs is not None:
                    candidate["schema"] = 3
                    candidate["source_attributes_sha256"] = metadata.attribute_digest(tuple(attrs))
                existing = _pending_records(state_fd)
                same = [record for record in existing if
                        {k: v for k, v in record.items() if k != "id"} == candidate]
                if len(same) > 1:
                    raise BoundaryRefused("Duplicate pending candidate identity")
                if not same and len(existing) >= 128:
                    raise BoundaryRefused("Pending candidate capacity exceeded")
                ident = same[0]["id"] if same else secrets.token_hex(16)
                candidate["id"] = ident
                if not same:
                    try:
                        os.stat("candidate-" + ident + ".json", dir_fd=state_fd,
                                follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise BoundaryRefused("Managed candidate identifier collision")
                fallback.compile_fallback(
                    source=relative, original=raw,
                    expected_source_sha256=source_sha256,
                    selected_entry_sha256=entry_sha256,
                    managed_id=ident, upstream=upstream, cache=cache)
                if (client._server(client._installed_server_config(root)) != origin
                        or _native_source_paths(root) != paths
                        or pre.inspect_source(relative, root=root) != before):
                    raise BoundaryRefused("Source or installed origin drift during preparation")
                status = _publish_approval(state_fd, ident, candidate, pending=True)
                return {"schema": 1, "status": status, "managed_id": ident,
                        "route_sha256": candidate["route_sha256"],
                        "approval_granted": False, "installed": False,
                        "write_eligible": False}
    except (pre.PreflightError, fallback.FallbackRefused, entries.EntryRefused,
            OSError, ValueError, RecursionError) as exc:
        raise BoundaryRefused("Protected candidate preparation refused") from exc


def review_current_candidate(ident: str, *, _test_root: Path | None = None) -> dict:
    """Internal, local root-only review of the exact pending proposal.

    No public CLI/status exposure or logging: even a canonical HTTPS path
    can contain sensitive repository identifiers. The trusted local
    administrator must compare the selected source and exact destination
    before explicit consent. No original bytes, attribute values, keys or
    write recipe leave the protected boundary. Recheck current source and
    authenticated catalog at review; approval independently rechecks again.
    """
    if os.getresuid() != (0, 0, 0) or os.uname().machine != "x86_64":
        raise BoundaryRefused("Native root authorization required")
    if type(ident) is not str or not IDENT.fullmatch(ident):
        raise BoundaryRefused("Invalid protected candidate identifier")
    root = Path("/") if _test_root is None else Path(_test_root)
    with _native_metadata_scope(root), _state(root) as (state_fd, owner):
        with _exclusive_lock(state_fd, owner):
            record = _manifest(state_fd, ident, pending=True)
            proposal, origin = _validate_record(
                root, state_fd, ident, record, pending=True, current_catalog=True)
            if origin is None or proposal.route_sha256 != record["route_sha256"]:
                raise BoundaryRefused("Pending review route is unverified")
            return {
                "schema": 1, "status": "reviewed-read-only", "managed_id": ident,
                "source": record["source"], "source_kind": proposal.kind,
                "source_sha256": record["source_sha256"],
                "entry_sha256": record["entry_sha256"],
                "upstream": record["upstream"], "cache": record["cache"],
                "route_sha256": record["route_sha256"],
                "proposed_source_sha256": proposal.proposed_sha256,
                "companion_required": proposal.companion is not None,
                "current_active_catalog_route_matched": True,
                "approval_issued": False, "installed": False, "write_eligible": False,
            }


def approve_current_candidate(ident: str, route_sha256: str, *,
                              _test_root: Path | None = None) -> dict:
    """Internal, uninstalled administrative issuance; no package source writes.

    The trusted preparer must have created a root-owned schema-2/3 pending record.
    The local administrator reviews the exact source and cache URI separately.
    Explicit exact route consent is a digest, not an arbitrary URI or recipe.
    The installed CLI has no entry point to this function.
    """
    if os.getresuid() != (0, 0, 0):
        raise BoundaryRefused("Root OS authorization required")
    if (type(ident) is not str or not IDENT.fullmatch(ident)
            or type(route_sha256) is not str or not DIGEST.fullmatch(route_sha256)):
        raise BoundaryRefused("Invalid fixed approval arguments")
    root = Path("/") if _test_root is None else Path(_test_root)
    with _native_metadata_scope(root), _state(root) as (state_fd, owner):
        with _exclusive_lock(state_fd, owner):
            record = _manifest(state_fd, ident, pending=True)
            if record["route_sha256"] != route_sha256:
                raise BoundaryRefused("Exact route consent does not match pending proposal")
            _validate_record(root, state_fd, ident, record,
                             pending=True, current_catalog=True)
            status = _publish_approval(state_fd, ident, record)
            return {"schema": 1, "status": status, "managed_id": ident,
                    "installed": False, "write_eligible": False}


def validate(ident: str, *, _test_root: Path | None = None) -> dict:
    """Verify one immutable local approval and source in a root-only boundary."""
    root = Path("/") if _test_root is None else Path(_test_root)
    with _native_metadata_scope(root), _state(root) as (state_fd, owner):
        with _exclusive_lock(state_fd, owner):
            record = _manifest(state_fd, ident)
            proposal, route_origin = _validate_record(
                root, state_fd, ident, record, current_catalog=root == Path("/"))
            return {
                "schema": 1, "status": "validated-read-only",
                "managed_id": ident,
                "source_digest_matched": True,
                "entry_digest_matched": True,
                "route_digest_matched": True,
                "source_inode_identity_matched": record["schema"] in (2, 3),
                "source_attributes_matched": record["schema"] == 3,
                "current_active_catalog_route_matched": route_origin is not None,
                "fallback_plan_generated": True,
                "multi_file_changes_required": proposal.companion is not None,
                "exclusive_client_lock_observed": True,
                "installed": False, "package_signatures_verified": False,
                "native_package_locks_verified": False,
                "native_fallback_verified": False,
                "write_eligible": False,
            }


def status() -> dict:
    if os.geteuid() != 0:
        raise BoundaryRefused("Root OS authorization required")
    return {
        "schema": 1, "status": "source-only-root-validation",
        "installed": False, "root_os_authorized": True,
        "actions": ["status", "validate"],
        "commit_available": False, "restore_available": False,
        "recover_available": False, "write_eligible": False,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise BoundaryRefused("Invalid fixed helper arguments")


def main(argv: list[str] | None = None, *, _test_root: Path | None = None) -> int:
    parser = _Parser(prog="repocache-client-root-boundary", add_help=False)
    parser.add_argument("--json", action="store_true")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("status", add_help=False)
    validate_cmd = commands.add_parser("validate", add_help=False)
    validate_cmd.add_argument("--candidate", required=True)
    arguments = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in arguments
    try:
        options = parser.parse_args(arguments)
        result = (status() if options.action == "status"
                  else validate(options.candidate, _test_root=_test_root))
        success = True
    except (BoundaryRefused, OSError, ValueError) as exc:
        # Never disclose manifest/source values, URLs, local paths or full
        # exception text which might contain untrusted sensitive data.
        code = ("ROOT_REQUIRED" if os.geteuid() != 0
                else "VALIDATION_REFUSED")
        result = {"schema": 1, "status": "refused", "ok": False,
                  "write_eligible": False, "error": {"code": code}}
        success = False
    if wants_json:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    elif success:
        print("Root validation complete; source writes disabled.")
    else:
        print("Source-only root helper refused the operation.", file=sys.stderr)
    return 0 if success else 3


if __name__ == "__main__":
    sys.exit(main())
