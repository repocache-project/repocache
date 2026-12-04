"""Collect one EPEL package's provenance as data inside a restricted container."""
import bz2
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tarfile
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import xmlrpc.client


NAME = "trafficserver"
VERSION = "10.2.1"
RELEASE = "1.el10_3"
NVR = f"{NAME}-{VERSION}-{RELEASE}"
EPEL_KEY = "7D8D15CBFC4E62688591FB2633D98517E37ED158"
KEY_ID = EPEL_KEY[-8:].lower()
UPSTREAM = "e395e13beab200008705fffb942e57bbc969c424"
FEDORA = "https://dl.fedoraproject.org/pub/epel"
MIRRORS = "https://mirrors.fedoraproject.org/metalink"
DIST_GIT = "https://src.fedoraproject.org/rpms/trafficserver"
LOOKASIDE = "https://src.fedoraproject.org/repo/pkgs/rpms/trafficserver"
KOJI = "https://koji.fedoraproject.org/kojihub"
APACHE = f"https://codeload.github.com/apache/trafficserver/tar.gz/{UPSTREAM}"
REPO = "http://linux.duke.edu/metadata/repo"
COMMON = "http://linux.duke.edu/metadata/common"
METALINK = "http://www.metalinker.org/"
MI = 1024 * 1024
SMALL = 64 * 1024
CHUNK = 64 * 1024
MAX_ARCHIVE = 144 * MI
MAX_SOURCE = 64 * MI
MAX_BINARY = 16 * MI
MAX_OPS = 24
MODULES = (
    "/usr/bin/traffic_server",
    "/usr/lib64/trafficserver/plugins/conf_remap.so",
    "/usr/lib64/trafficserver/plugins/header_rewrite.so",
)
DIGEST = {"sha256": 64, "sha512": 128}
SAFE_MEMBER = re.compile(r"[A-Za-z0-9._+/@ -]{1,220}", re.ASCII)


class Blocked(Exception):
    """Fixed diagnostic exit with a public-safe reason."""

    def __init__(self, gate, reason):
        self.gate = gate
        self.reason = reason


def require(condition, gate, reason):
    if not condition:
        raise Blocked(gate, reason)


def hex_value(value, length):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value)


def number(value, limit, gate):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value), gate, "integer-format")
    result = int(value)
    require(0 < result <= limit, gate, "integer-limit")
    return result


def emit(gate, **fields):
    line = json.dumps({"ats_gate": gate, **fields}, sort_keys=True, ensure_ascii=True)
    require(len(line) <= 8192, 36, "evidence-size")
    print(line, flush=True)


class Transport:
    """Fixed method/URL call sites, HTTPS with bounded streamed response bytes."""

    def __init__(self):
        self.count = 0
        self.context = ssl.create_default_context()
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2

    def get(self, url, limit, label, *, save=None, allow_404=False, body=None):
        self.count += 1
        require(self.count <= MAX_OPS, 31, "request-budget")
        parts = urlsplit(url)
        require(parts.scheme == "https" and parts.netloc in {
            "dl.fedoraproject.org", "mirrors.fedoraproject.org", "koji.fedoraproject.org",
            "src.fedoraproject.org", "codeload.github.com",
        } and not parts.fragment and parts.path.startswith("/"), 31, "route")
        require(body is None or url == KOJI, 31, "method")
        path = parts.path + ("?" + parts.query if parts.query else "")
        connection = http.client.HTTPSConnection(parts.netloc, timeout=12, context=self.context)
        headers = {"Accept-Encoding": "identity", "User-Agent": "RepoCache-provenance/1"}
        if body is not None:
            headers["Content-Type"] = "text/xml"
        deadline = time.monotonic() + 40
        try:
            connection.request("POST" if body is not None else "GET", path, body=body, headers=headers)
            with connection.getresponse() as response:
                if allow_404 and response.status == 404:
                    return None
                if response.status != 200:
                    raise Blocked(31, f"{label}-http-{response.status:03}")
                require(response.headers.get_all("Content-Encoding", []) in ([], ["identity"]), 31, "encoding")
                lengths = response.headers.get_all("Content-Length", [])
                encoding = response.headers.get_all("Transfer-Encoding", [])
                require(len(lengths) <= 1 and encoding in ([], ["chunked"]) and
                        not (lengths and encoding), 31, "response-framing")
                length = number(lengths[0], limit, 31) if lengths else None
                stream = save.open("xb") if save else io.BytesIO()
                with stream:
                    digest = hashlib.sha256()
                    size = 0
                    while True:
                        require(time.monotonic() < deadline, 31, f"{label}-deadline")
                        chunk = response.read1(min(CHUNK, limit - size + 1))
                        if not chunk:
                            break
                        size += len(chunk)
                        require(size <= limit, 31, f"{label}-size")
                        digest.update(chunk)
                        stream.write(chunk)
                    require(size > 0 and (length is None or size == length), 31, f"{label}-length")
                    return (size, digest.hexdigest()) if save else stream.getvalue()
        except (OSError, http.client.HTTPException):
            raise Blocked(31, f"{label}-transport") from None
        finally:
            connection.close()


@dataclass(frozen=True)
class Artifact:
    arch: str
    root: str
    mirror: str
    limit: int

    @property
    def filename(self):
        return f"{NVR}.{self.arch}.rpm"

    @property
    def relative(self):
        return f"Packages/t/{self.filename}"

    @property
    def url(self):
        return f"{self.root}/{self.relative}"


BINARY = Artifact("x86_64", FEDORA + "/10.3/Everything/x86_64",
                  MIRRORS + "?repo=epel-10.3&arch=x86_64", MAX_BINARY)
SOURCE = Artifact("src", FEDORA + "/10.3/Everything/source/tree",
                  MIRRORS + "?repo=epel-source-10.3&arch=source", MAX_SOURCE)


def xml_data(data, gate):
    require(isinstance(data, bytes) and b"\0" not in data and
            b"<!DOCTYPE" not in data and b"<!ENTITY" not in data, gate, "xml-declaration")
    try:
        # UTF-8 only avoids byte-representation ambiguity in the declaration check.
        data.decode("utf-8")
    except UnicodeError:
        raise Blocked(gate, "xml-encoding") from None
    require(not re.match(rb"""<\?xml[^?]*encoding\s*=\s*['"](?!UTF-8['"]|utf-8['"])""",
                         data.removeprefix(b"\xef\xbb\xbf")), gate, "xml-encoding")
    return data


def node_tag(namespace, local):
    return f"{{{namespace}}}{local}"


def one(parent, namespace, name, gate=32):
    found = parent.findall(node_tag(namespace, name))
    require(len(found) == 1, gate, "missing-or-duplicate-field")
    return found[0]


def xml_tree(data, gate):
    try:
        root = ET.fromstring(xml_data(data, gate))
    except ET.ParseError:
        raise Blocked(gate, "malformed-xml") from None
    require(all("{http://www.w3.org/XML/1998/namespace}base" not in elt.attrib for elt in root.iter()),
            gate, "xml-base")
    return root


def hash_fields(node, gate):
    alg = node.get("type")
    require(alg in DIGEST and hex_value(node.text, DIGEST[alg]), gate, "digest-format")
    return alg, node.text


def verify_metalink(data, repomd):
    root = xml_tree(data, 32)
    require(root.tag == node_tag(METALINK, "metalink"), 32, "metalink-namespace")
    files = one(root, METALINK, "files")
    item = one(files, METALINK, "file")
    require(item.get("name") == "repomd.xml", 32, "metalink-file")
    hashes = one(item, METALINK, "verification").findall(node_tag(METALINK, "hash"))
    strong = [hash_fields(h, 32) for h in hashes if h.get("type") in DIGEST]
    require(strong and len({alg for alg, _ in strong}) == len(strong), 32, "metalink-digest-count")
    require(all(hashlib.new(alg, repomd).hexdigest() == value for alg, value in strong),
            32, "metalink-digest")
    size_fields = item.findall(node_tag(METALINK, "size"))
    require(len(size_fields) <= 1 and (not size_fields or
            number(size_fields[0].text, SMALL, 32) == len(repomd)), 32, "metalink-size")


def primary_reference(data):
    root = xml_tree(data, 32)
    require(root.tag == node_tag(REPO, "repomd"), 32, "repomd-namespace")
    primary = [r for r in root.findall(node_tag(REPO, "data")) if r.get("type") == "primary"]
    require(len(primary) == 1, 32, "primary-count")
    record = primary[0]
    location = one(record, REPO, "location").get("href", "")
    require(re.fullmatch(r"repodata/[0-9a-f]{64,128}-primary\.xml\.(gz|zst)", location)
            and "%" not in location, 32, "primary-path")
    checksum = hash_fields(one(record, REPO, "checksum"), 32)
    raw_checksum = hash_fields(one(record, REPO, "open-checksum"), 32)
    size = number(one(record, REPO, "size").text, 16 * MI, 32)
    raw_size = number(one(record, REPO, "open-size").text, 48 * MI, 32)
    return location, checksum, size, raw_checksum, raw_size


@contextmanager
def output_stream(args, failure):
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=tool_env()) as process:
        try:
            yield process.stdout
            require(process.wait(timeout=10) == 0, *failure)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


class ZstdStream:
    """Bounded single-frame decoder using the pinned image's native zstd library."""

    def __init__(self, source):
        import ctypes

        class Buffer(ctypes.Structure):
            _fields_ = [("address", ctypes.c_void_p), ("size", ctypes.c_size_t),
                        ("position", ctypes.c_size_t)]

        self.ctypes = ctypes
        self.buffer = Buffer
        self.source = source
        self.lib = ctypes.CDLL("/usr/lib64/libzstd.so.1")
        signatures = {
            "ZSTD_versionNumber": ([], ctypes.c_uint),
            "ZSTD_createDStream": ([], ctypes.c_void_p),
            "ZSTD_freeDStream": ([ctypes.c_void_p], ctypes.c_size_t),
            "ZSTD_initDStream": ([ctypes.c_void_p], ctypes.c_size_t),
            "ZSTD_isError": ([ctypes.c_size_t], ctypes.c_uint),
            "ZSTD_DCtx_setParameter": ([ctypes.c_void_p, ctypes.c_int, ctypes.c_int], ctypes.c_size_t),
            "ZSTD_decompressStream": ([ctypes.c_void_p, ctypes.POINTER(Buffer),
                                       ctypes.POINTER(Buffer)], ctypes.c_size_t),
        }
        for name, (arguments, result) in signatures.items():
            call = getattr(self.lib, name)
            call.argtypes = arguments
            call.restype = result
        self.session = self.lib.ZSTD_createDStream()
        require(self.session, 32, "zstd-allocation")
        try:
            self.check(self.lib.ZSTD_initDStream(self.session))
            # ZSTD_d_windowLogMax is parameter 100 in zstd.h. Limit to 128 MiB.
            self.check(self.lib.ZSTD_DCtx_setParameter(self.session, 100, 27))
        except BaseException:
            self.close()
            raise
        self.input = Buffer()
        self.input_bytes = None
        self.done = False

    def check(self, code):
        require(not self.lib.ZSTD_isError(code), 32, "zstd-decompression")
        return code

    def close(self):
        self.lib.ZSTD_freeDStream(self.session)

    def read(self, size):
        if self.done or size == 0:
            return b""
        require(0 < size <= CHUNK, 32, "zstd-read-bound")
        out = self.ctypes.create_string_buffer(size)
        output = self.buffer(self.ctypes.addressof(out), size, 0)
        while output.position == 0:
            if self.input.position == self.input.size:
                block = self.source.read(CHUNK)
                self.input_bytes = self.ctypes.create_string_buffer(block)
                self.input = self.buffer(self.ctypes.addressof(self.input_bytes), len(block), 0)
            initial = self.input.position
            code = self.check(self.lib.ZSTD_decompressStream(
                self.session, self.ctypes.byref(output), self.ctypes.byref(self.input)))
            if code == 0:
                require(self.input.position == self.input.size and not self.source.read(1),
                        32, "zstd-trailing-frame-or-bytes")
                self.done = True
                break
            require(output.position or self.input.position > initial, 32, "zstd-truncated-frame")
        return out.raw[:output.position]


@contextmanager
def primary_stream(path, suffix):
    if suffix == "zst":
        with path.open("rb") as source:
            stream = ZstdStream(source)
            try:
                yield stream
            finally:
                stream.close()
    else:
        with gzip.open(path, "rb") as stream:
            yield stream


def stream_digest(source, limit, algorithm, gate, output=None):
    digest = hashlib.new(algorithm)
    size = 0
    while True:
        chunk = source.read(min(CHUNK, limit - size + 1))
        if not chunk:
            return size, digest.hexdigest()
        size += len(chunk)
        require(size <= limit, gate, "stream-limit")
        digest.update(chunk)
        if output:
            output.write(chunk)


def clean_primary_xml(path):
    # Scan underneath the streaming XML parser, including byte sequences spanning reads.
    previous = b""
    with path.open("rb") as stream:
        prefix = stream.read(1024)
        xml_data(prefix.decode("utf-8", errors="ignore").encode("utf-8"), 32)
        stream.seek(0)
        while chunk := stream.read(CHUNK):
            data = previous + chunk
            require(b"\0" not in data and b"<!DOCTYPE" not in data and b"<!ENTITY" not in data,
                    32, "primary-xml-declaration")
            previous = data[-16:]


def package_record(path, artifact):
    clean_primary_xml(path)
    matches = []
    stack = []
    count = 0
    try:
        for event, elem in ET.iterparse(path, events=("start", "end")):
            if event == "start":
                stack.append(elem)
                if len(stack) == 1:
                    require(elem.tag == node_tag(COMMON, "metadata"), 32, "primary-namespace")
                require(len(stack) <= 12 and "{http://www.w3.org/XML/1998/namespace}base" not in
                        elem.attrib, 32, "primary-shape")
                continue
            if len(stack) == 2:
                count += 1
                require(count <= 100000 and elem.tag == node_tag(COMMON, "package") and
                        elem.get("type") == "rpm", 32, "primary-package-shape")
                name = one(elem, COMMON, "name").text
                arch = one(elem, COMMON, "arch").text
                version = one(elem, COMMON, "version")
                if (name, arch, version.get("ver"), version.get("rel")) == (
                        NAME, artifact.arch, VERSION, RELEASE):
                    require(version.get("epoch") == "0", 35, "metadata-epoch")
                    loc = one(elem, COMMON, "location")
                    require(loc.attrib == {"href": artifact.relative}, 35, "package-path")
                    size = number(one(elem, COMMON, "size").get("package"), artifact.limit, 35)
                    check = one(elem, COMMON, "checksum")
                    require(check.get("pkgid") == "YES", 32, "package-checksum-id")
                    matches.append((size, hash_fields(check, 35)))
                    require(len(matches) == 1, 35, "ambiguous-package")
                stack[0].remove(elem)
            stack.pop()
    except ET.ParseError:
        raise Blocked(32, "primary-xml") from None
    require(count and len(matches) == 1, 35, "stable-package-unavailable")
    return matches[0]


def tool_env():
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": os.getcwd()}


def command(args, gate, reason, limit=64 * 1024):
    with output_stream(args, (gate, reason)) as stream:
        out = stream.read(limit + 1)
        require(len(out) <= limit, gate, "tool-output-limit")
        return out.decode("utf-8", errors="strict")


def native_tool_inventory():
    expected = {
        "/usr/bin/python3": "python3 3.12.16-2.el10_3 x86_64 AlmaLinux",
        "/usr/bin/rpm": "rpm 4.19.1.1-29.el10_3.alma.1 x86_64 AlmaLinux",
        "/usr/bin/rpmkeys": "rpm 4.19.1.1-29.el10_3.alma.1 x86_64 AlmaLinux",
        "/usr/bin/rpm2cpio": "rpm 4.19.1.1-29.el10_3.alma.1 x86_64 AlmaLinux",
        "/usr/bin/gpg": "gnupg2 2.4.5-5.el10 x86_64 AlmaLinux",
        "/usr/bin/gpg-agent": "gnupg2 2.4.5-5.el10 x86_64 AlmaLinux",
        "/usr/bin/gpgconf": "gnupg2 2.4.5-5.el10 x86_64 AlmaLinux",
        "/usr/lib64/libzstd.so.1": "libzstd 1.5.5-9.el10 x86_64 AlmaLinux",
    }
    versions = {"/usr/bin/python3": "Python 3.12.16", "/usr/bin/rpm": "RPM version 4.19.1.1",
                "/usr/bin/rpmkeys": "RPM version 4.19.1.1", "/usr/bin/gpg": "gpg (GnuPG) 2.4.5"}
    inventory = {}
    rpm = "/usr/bin/rpm"
    for path, owner in expected.items():
        name = path.rsplit("/", 1)[-1]
        access = os.R_OK if path.startswith("/usr/lib64") else os.X_OK
        if not os.access(path, access):
            inventory[name] = "missing-or-inaccessible"
            continue
        if not os.access(rpm, os.X_OK):
            inventory[name] = "owner-unverified-rpm-unavailable"
            continue
        try:
            actual = command([rpm, "-qf", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{ARCH} %{VENDOR}\n",
                              "--", path], 30, "tool-owner").strip()
            require(actual == owner, 30, "package-identity")
            if path in versions:
                actual_version = command([path, "--version"], 30, "tool-version").splitlines()
                require(actual_version and actual_version[0] == versions[path], 30, "tool-version")
            inventory[name] = {"owner": owner, "version": versions.get(path)}
        except (Blocked, OSError, UnicodeError, subprocess.SubprocessError) as error:
            inventory[name] = error.reason if isinstance(error, Blocked) else "tool-probe-failed"
    return inventory


def tool_versions():
    inventory = native_tool_inventory()
    emit("tools", inventory=inventory)
    require(all(isinstance(value, dict) for value in inventory.values()), 30, "tool-inventory")


def gpg_base(home):
    return ["/usr/bin/gpg", "--no-options", "--batch", "--no-auto-key-retrieve", "--homedir", str(home)]


def verify_key_listing(listing, now, fingerprint=EPEL_KEY):
    rows = [line.split(":") for line in listing.splitlines() if line]
    pub = [row for row in rows if row[0] == "pub"]
    fingerprints = [row for row in rows if row[0] == "fpr"]
    require(len(pub) == 1 and len(fingerprints) == 1 and all(r[0] != "sub" for r in rows),
            33, "key-count")
    row = pub[0]
    require(len(row) > 11 and len(fingerprints[0]) > 9 and fingerprints[0][9] == fingerprint and
            row[2:5] == ["4096", "1", fingerprint[-16:]] and row[1] not in {"r", "e", "d", "i"} and
            "s" in row[11] and "D" not in row[11], 33, "key-identity-or-usage")
    created = number(row[5], 2**40, 33)
    expires = number(row[6], 2**40, 33) if row[6] else None
    require(created <= now and (expires is None or expires > now), 33, "key-validity-time")


def key_setup(network, work):
    key_path = work / "epel-key"
    home = work / "gnupg"
    rpmdb = work / "rpmdb"
    home.mkdir(mode=0o700)
    rpmdb.mkdir(mode=0o700)
    url = FEDORA + "/RPM-GPG-KEY-EPEL-10"
    size, digest = network.get(url, SMALL, "epel-key", save=key_path)
    gpg = gpg_base(home)
    listing = command([*gpg, "--with-colons", "--with-fingerprint", "--show-keys",
                       str(key_path)], 33, "key-inspection")
    verify_key_listing(listing, int(time.time()))
    command([*gpg, "--import", str(key_path)], 33, "gpg-key-import")
    command([*rpmkeys(rpmdb), "--import", str(key_path)], 33, "rpm-key-import")
    emit("key", fingerprint=EPEL_KEY, url=url, size=size, sha256=digest)
    return gpg, rpmdb


def rpmkeys(rpmdb):
    return ["/usr/bin/rpmkeys", "--dbpath", str(rpmdb), "--define", "_keyring rpmdb"]


def verify_rpm_status(report, filename, fingerprint=EPEL_KEY):
    lines = report.strip().splitlines()
    require(lines and lines[0] == filename + ":", 34, "rpm-report-shape")
    checks = [line.strip() for line in lines[1:]]
    require(checks and all(line.endswith(": OK") for line in checks), 34, "rpm-verification")
    valid_signatures = [
        line for line in checks if re.fullmatch(
            rf"Header V4 RSA/SHA(?:256|384|512) Signature, key ID (?:{fingerprint[-16:].lower()}|{fingerprint[-8:].lower()}): OK", line)
    ]
    require(len(valid_signatures) == 1 and checks.count("Header SHA256 digest: OK") == 1 and
            checks.count("Payload SHA256 digest: OK") == 1, 34, "positive-signature-and-digests-required")



def verify_detached_status(status, fingerprint=EPEL_KEY):
    records = [line.split() for line in status.splitlines()]
    valid = [r for r in records if r[:2] == ["[GNUPG:]", "VALIDSIG"]]
    denied = {"BADSIG", "ERRSIG", "REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYEXPIRED", "NO_PUBKEY"}
    require(len(valid) == 1 and len(valid[0]) > 9 and valid[0][2] == fingerprint and
            valid[0][9] in {"8", "9", "10"} and
            not any(len(r) > 1 and r[1] in denied for r in records),
            32, "metadata-signature-status")

def metadata_mode(network, gpg, work, url, repomd):
    # EPEL EL10 publishes package-signing policy; authenticate any detached metadata
    # signature encountered, and report absence separately from the TLS/hash chain.
    signature_url = url + ".asc"
    sig = network.get(signature_url, SMALL, "repomd-signature", allow_404=True)
    if sig is None:
        return "absent-404-https-metalink"
    sigfile = work / "repomd.asc"
    datafile = work / "repomd.xml"
    sigfile.write_bytes(sig)
    datafile.write_bytes(repomd)
    try:
        status = command([*gpg, "--status-fd", "1", "--verify", str(sigfile), str(datafile)],
                         32, "metadata-signature")
        verify_detached_status(status)
    finally:
        sigfile.unlink()
        datafile.unlink()
    return "signed-pinned-epel-key"


def acquire_package(network, work, artifact, gpg, rpmdb):
    url = artifact.root + "/repodata/repomd.xml"
    metalink = network.get(artifact.mirror, SMALL, "metalink")
    repomd = network.get(url, SMALL, "repomd")
    verify_metalink(metalink, repomd)
    metadata_signature = metadata_mode(network, gpg, work, url, repomd)
    location, check, size, raw_check, raw_size = primary_reference(repomd)
    compressed = work / "primary.compressed"
    raw = work / "primary.xml"
    primary_url = f"{artifact.root}/{location}"
    network.get(primary_url, size, "primary", save=compressed)
    with compressed.open("rb") as stream:
        observed = stream_digest(stream, size, check[0], 32)
    require(observed == (size, check[1]), 32, "primary-compressed-digest")
    with primary_stream(compressed, location.rsplit(".", 1)[1]) as stream, raw.open("xb") as target:
        observed = stream_digest(stream, raw_size, raw_check[0], 32, target)
    require(observed == (raw_size, raw_check[1]), 32, "primary-open-digest")
    expected_size, expected_hash = package_record(raw, artifact)
    raw.unlink()
    compressed.unlink()
    emit("metadata", arch=artifact.arch, mode=metadata_signature, metalink=artifact.mirror,
         repomd_url=url, repomd_sha256=hashlib.sha256(repomd).hexdigest(), repomd_size=len(repomd),
         primary_url=primary_url, primary_digest=check[1], primary_algorithm=check[0], primary_size=size)

    path = work / artifact.filename
    size, sha256 = network.get(artifact.url, expected_size, "stable-package", save=path)
    with path.open("rb") as stream:
        observed = stream_digest(stream, expected_size, expected_hash[0], 34)
    require(observed == (expected_size, expected_hash[1]), 34, "package-metadata-digest")
    report = command([*rpmkeys(rpmdb), "--checksig", "--verbose", str(path)],
                     34, "rpmkeys")
    verify_rpm_status(report, str(path))
    tags = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCHSUFFIX}\t%{SOURCERPM}\t%{SHA256HEADER}\n"
    fields = command(["/usr/bin/rpm", "-qp", "--qf", tags, str(path)], 35, "rpm-query")
    header = verify_rpm_identity(fields, artifact)
    emit("signed-package", nevra=f"{NAME}-0:{VERSION}-{RELEASE}.{artifact.arch}", url=artifact.url,
         sha256=sha256, size=size, header_sha256=header)
    return path, header


def verify_rpm_identity(output, artifact):
    fields = output.removesuffix("\n").split("\t")
    expected = [NAME, "0", VERSION, RELEASE, f".{artifact.arch}",
                SOURCE.filename if artifact.arch == BINARY.arch else "(none)"]
    require(len(fields) == 7 and fields[:6] == expected and hex_value(fields[6], 64),
            35, "rpm-nevra-or-source-rpm")
    return fields[6]


def modules(binary):
    algo = command(["/usr/bin/rpm", "-qp", "--qf", "%{FILEDIGESTALGO}\n", str(binary)], 35, "file-algorithm")
    require(algo == "8\n", 35, "file-digest-algorithm")
    fmt = "[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEMODES:octal}\n]"
    output = command(["/usr/bin/rpm", "-qp", "--qf", fmt, str(binary)], 35, "rpm-files", 512 * 1024)
    result = {}
    for line in output.splitlines():
        fields = line.split("\t")
        require(len(fields) == 3, 35, "rpm-file-record")
        name, digest, mode = fields
        if name in MODULES:
            require(name not in result and hex_value(digest, 64) and
                    re.fullmatch(r"[0-7]{5,8}", mode) and stat.S_ISREG(int(mode, 8)), 35, "module-file")
            result[name] = digest
    require(set(result) == set(MODULES), 35, "module-missing")
    emit("modules", sha256=result)


def rpc_reply(data):
    root = xml_tree(data, 36)
    require(root.tag == "methodResponse" and len(root) == 1 and root[0].tag == "params",
            36, "koji-response-envelope")
    for record in root.iter("struct"):
        names = []
        for member in record:
            require(member.tag == "member" and [f.tag for f in member] == ["name", "value"],
                    36, "koji-response-field")
            name = member[0].text
            require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name),
                    36, "koji-response-name")
            names.append(name)
        require(len(names) <= 256 and len(names) == len(set(names)), 36, "koji-duplicate-field")
    try:
        values, method = xmlrpc.client.loads(data, use_builtin_types=True)
    except (ValueError, TypeError, RecursionError, xmlrpc.client.Error):
        raise Blocked(36, "koji-xmlrpc") from None
    require(len(values) == 1 and method is None, 36, "koji-response-count")
    return values[0]


def rpc(network, method, *args):
    require(method in {"getBuild", "getTaskInfo", "listRPMs"}, 36, "koji-method")
    body = xmlrpc.client.dumps(args, methodname=method, allow_none=False).encode("ascii")
    return rpc_reply(network.get(KOJI, 512 * 1024, "koji-" + method, body=body))


def koji_id(value):
    return type(value) is int and 0 < value <= 2147483647


def source_commit(value):
    require(isinstance(value, str), 36, "koji-scm")
    match = re.fullmatch(
        r"(?:git\+)?https://(?:src|pkgs)\.fedoraproject\.org/rpms/trafficserver(?:\.git)?#([0-9a-f]{40})",
        value,
    )
    require(match is not None, 36, "koji-scm")
    return match[1]


def verify_koji(build, task, entries, headers):
    require(isinstance(build, dict) and build.get("nvr") == NVR and
            [build.get(field) for field in ("name", "version", "release")] == [NAME, VERSION, RELEASE]
            and build.get("state") == 1 and build.get("epoch") in (None, 0) and
            build.get("draft") in (None, False) and koji_id(build.get("id")) and
            koji_id(build.get("task_id")), 36, "koji-build")
    require(isinstance(task, dict) and task.get("id") == build["task_id"] and
            task.get("method") == "build" and task.get("state") == 2, 36, "koji-task")
    request = task.get("request")
    require(isinstance(request, (list, tuple)) and 2 <= len(request) <= 3,
            36, "koji-task-request")
    require(request[1] == "epel10.3", 36, "koji-build-target")
    if len(request) == 3:
        require(isinstance(request[2], dict) and request[2].get("scratch") in (None, False) and
                request[2].get("draft") in (None, False), 36, "koji-build-options")
    commit = source_commit(request[0])
    if build.get("source") is not None:
        require(source_commit(build["source"]) == commit, 36, "koji-build-scm-mismatch")
    require(isinstance(entries, (list, tuple)) and 2 <= len(entries) <= 160 and
            all(isinstance(row, dict) for row in entries), 36, "koji-rpm-inventory")
    ids = {}
    for arch, header in headers.items():
        matches = [r for r in entries if r.get("name") == NAME and r.get("arch") == arch]
        require(len(matches) == 1, 36, "koji-rpm-count")
        rpm = matches[0]
        require(rpm.get("build_id") == build["id"] and rpm.get("version") == VERSION and
                rpm.get("release") == RELEASE and rpm.get("epoch") in (None, 0) and
                rpm.get("external_repo_id") in (None, 0) and not rpm.get("metadata_only") and
                not rpm.get("draft") and koji_id(rpm.get("id")) and
                hex_value(rpm.get("sha256header"), 64) and rpm["sha256header"] == header,
                36, "koji-rpm-signed-header-mismatch")
        ids[arch] = rpm["id"]
    require(len(set(ids.values())) == 2, 36, "koji-duplicate-rpm-id")
    return commit, ids


def gather_build(network, headers):
    build = rpc(network, "getBuild", NVR, True)
    require(isinstance(build, dict) and koji_id(build.get("id")) and
            koji_id(build.get("task_id")), 36, "koji-build-unavailable")
    task = rpc(network, "getTaskInfo", build["task_id"], True, True)
    entries = rpc(network, "listRPMs", build["id"])
    commit, ids = verify_koji(build, task, entries, headers)
    emit("build", hub=KOJI, build_id=build["id"], task_id=build["task_id"],
         rpm_ids=ids, dist_git_commit=commit)
    return commit


def member_name(raw):
    require(isinstance(raw, str) and SAFE_MEMBER.fullmatch(raw) and all(
            part not in {"", ".", ".."} for part in raw.split("/")), 36, "unsafe-source-path")
    return raw


def exact_read(stream, count):
    data = stream.read(count)
    require(len(data) == count, 36, "truncated-source-data")
    return data


def part_digest(source, size, target=None, retain=False):
    digest = hashlib.sha256()
    remaining = size
    kept = bytearray() if retain else None
    while remaining:
        data = exact_read(source, min(CHUNK, remaining))
        remaining -= len(data)
        digest.update(data)
        if target:
            target.write(data)
        if kept is not None:
            kept.extend(data)
    return size, digest.hexdigest(), bytes(kept) if kept is not None else None


def source_name(name):
    return re.fullmatch(r"trafficserver-10\.2\.1\.tar\.(?:bz2|gz)", name)


def cpio_inventory(stream, archive):
    """Read RPM's newc stream, copying only the named upstream tarball as data."""
    manifest = {}
    total = 0
    while True:
        header = exact_read(stream, 110)
        require(header[:6] == b"070701" and re.fullmatch(rb"[0-9a-fA-F]{104}", header[6:]),
                36, "srpm-cpio-header")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, link_count, size, namesize = fields[1], fields[4], fields[6], fields[11]
        require(2 <= namesize <= 222, 36, "srpm-cpio-name-length")
        raw = exact_read(stream, namesize)
        require(raw.endswith(b"\0") and b"\0" not in raw[:-1], 36, "srpm-cpio-name")
        name = raw[:-1].decode("ascii").removeprefix("./")
        require(not any(exact_read(stream, (-110 - namesize) % 4)), 36, "srpm-cpio-padding")
        if name == "TRAILER!!!":
            require(size == 0, 36, "srpm-cpio-trailer")
            break
        name = member_name(name)
        require("/" not in name and name not in manifest and stat.S_ISREG(mode) and link_count == 1
                and len(manifest) < 64 and size <= MAX_SOURCE, 36, "srpm-cpio-member")
        total += size
        require(total <= 96 * MI, 36, "srpm-cpio-limit")
        if source_name(name):
            require(not archive.exists(), 36, "duplicate-upstream-tar")
            with archive.open("xb") as target:
                observed = part_digest(stream, size, target)
        else:
            observed = part_digest(stream, size)
        require(not any(exact_read(stream, (-size) % 4)), 36, "srpm-cpio-padding")
        manifest[name] = observed[:2]
    require(not any(stream.read(513)) and stream.read(1) == b"", 36, "srpm-cpio-trailing")
    require("trafficserver.spec" in manifest and archive.is_file(), 36, "srpm-required-source")
    return manifest


class LimitedStream:
    """Bound decompressed TAR bytes, including extension headers and padding."""

    def __init__(self, stream, limit):
        self.stream = stream
        self.remaining = limit

    def read(self, size):
        require(0 <= size <= self.remaining, 36, "tar-decompression-limit")
        block = self.stream.read(size)
        self.remaining -= len(block)
        return block


def tar_inventory(path, root, *, packing=False):
    """Hash regular archive members without extracting the archive's paths."""
    manifest = {}
    capture = {}
    seen = set()
    with path.open("rb") as raw:
        signature = raw.read(6)
    if signature.startswith(b"BZh"):
        opener = bz2.open
    elif signature.startswith(b"\x1f\x8b"):
        opener = gzip.open
    else:
        raise Blocked(36, "source-archive-compression")
    with opener(path, "rb") as raw, tarfile.open(
            fileobj=LimitedStream(raw, MAX_ARCHIVE), mode="r|", encoding="utf-8", errors="strict") as tar:
        for entry in tar:
            name = member_name(entry.name)
            require(name not in seen and len(seen) < (256 if packing else 8000) and
                    (name == root or name.startswith(root + "/")), 36, "tar-root-or-member-count")
            seen.add(name)
            if entry.isdir():
                continue
            require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not entry.sparse
                    and name != root and 0 <= entry.size <= 16 * MI, 36, "tar-member-type-or-size")
            relative = name[len(root) + 1:]
            keep = relative in ({"sources"} if packing else {"README.md"})
            require(not keep or entry.size <= SMALL, 36, "source-text-cap")
            with tar.extractfile(entry) as stream:
                size, digest, data = part_digest(stream, entry.size, retain=keep)
            manifest[relative] = (size, digest, bool(entry.mode & 0o111))
            if keep:
                capture[relative] = data
    require(manifest, 36, "empty-tar")
    return manifest, capture


def lookaside_list(data):
    require(isinstance(data, bytes) and 0 < len(data) <= SMALL, 36, "lookaside-list-missing")
    refs = {}
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(r"SHA512 \(([A-Za-z0-9._+-]{1,120})\) = ([a-fA-F0-9]{128})", line)
        require(match is not None, 36, "lookaside-entry")
        name = member_name(match[1])
        require(name not in refs and len(refs) < 8, 36, "lookaside-count")
        refs[name] = match[2].lower()
    require(sum(bool(source_name(name)) for name in refs) == 1, 36, "lookaside-upstream-source")
    return refs


def bind_distgit(srpm, distgit, lookaside):
    relevant = {name for name in distgit if name.endswith((".spec", ".patch", ".diff"))}
    require("trafficserver.spec" in relevant and relevant <= srpm.keys() and
            lookaside.keys() <= srpm.keys() and not (lookaside.keys() & distgit.keys()),
            36, "source-members-missing")
    for name, value in srpm.items():
        if name not in lookaside:
            require(name in distgit and value == distgit[name][:2], 36, "distgit-member-digest")


def bind_upstream(source, tag, readme):
    if source == tag:
        return "raw-tag-tree"
    # Exact ASF 10.2.1 CMake asf-distdir transformation.
    require(isinstance(readme, bytes) and "README.md" in tag, 36, "upstream-readme")
    cleaned = b"".join(line for line in readme.splitlines(keepends=True)
                       if not re.search(rb"img.shields.io", line))
    if cleaned and not cleaned.endswith(b"\n"):
        cleaned += b"\n"
    export = {name: info for name, info in tag.items() if not name.startswith("ci/")}
    export["README.md"] = (len(cleaned), hashlib.sha256(cleaned).hexdigest(),
                           tag["README.md"][2])
    require(source == export, 36, "upstream-tree-digest-mismatch")
    return "asf-10.2.1-distdir"


def manifest_hash(manifest):
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def complete_source(network, work, source, commit):
    archive = work / "upstream-from-srpm.tar"
    with output_stream(["/usr/bin/rpm2cpio", str(source)], (36, "rpm2cpio")) as stream:
        srpm_manifest = cpio_inventory(stream, archive)
    source.unlink()

    packed = work / "distgit.tar.gz"
    root = NAME + "-" + commit
    packing_url = f"{DIST_GIT}/archive/{commit}/{root}.tar.gz"
    size, digest = network.get(packing_url, 12 * MI, "distgit-archive", save=packed)
    distgit, capture = tar_inventory(packed, root, packing=True)
    packed.unlink()
    lookaside = lookaside_list(capture.get("sources"))
    bind_distgit(srpm_manifest, distgit, lookaside)
    emit("dist-git", url=packing_url, size=size, sha256=digest, commit=commit,
         manifest_sha256=manifest_hash(distgit), members=len(distgit))
    for name, checksum in sorted(lookaside.items()):
        limit, expected_sha256 = srpm_manifest[name]
        data = work / "lookaside-data"
        url = f"{LOOKASIDE}/{name}/sha512/{checksum}/{name}"
        observed = network.get(url, limit, "lookaside-object", save=data)
        require(observed == (limit, expected_sha256), 36, "lookaside-srpm-digest")
        with data.open("rb") as stream:
            require(stream_digest(stream, limit, "sha512", 36) == (limit, checksum),
                    36, "lookaside-published-digest")
        data.unlink()
        emit("lookaside", url=url, size=limit, sha256=expected_sha256, sha512=checksum)

    observed_source, _ = tar_inventory(archive, NAME + "-" + VERSION)
    archive.unlink()
    reference = work / "apache-tag.tar.gz"
    size, digest = network.get(APACHE, 48 * MI, "apache-upstream", save=reference)
    upstream, captured = tar_inventory(reference, NAME + "-" + UPSTREAM)
    reference.unlink()
    profile = bind_upstream(observed_source, upstream, captured.get("README.md"))
    emit("source-binding", upstream_commit=UPSTREAM, url=APACHE, size=size, sha256=digest,
         export_profile=profile, upstream_manifest_sha256=manifest_hash(observed_source),
         srpm_manifest_sha256=manifest_hash(srpm_manifest), members=len(srpm_manifest))
    for name, (size, digest) in sorted(srpm_manifest.items()):
        emit("source-member", path=name, size=size, sha256=digest)


def isolation():
    require(os.getuid() == os.getgid() == 65534 and os.uname().machine == "x86_64", 15, "identity")
    release = Path("/etc/os-release").read_text().splitlines()
    require({"ID=\"almalinux\"", "VERSION_ID=\"10.3\"", "PLATFORM_ID=\"platform:el10\""} <=
            set(release), 15, "distribution")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
                  if ":" in line)
    require(status.get("CapEff", "").strip() == "0000000000000000" and
            status.get("NoNewPrivs", "").strip() == "1" and status.get("Seccomp", "").strip() == "2",
            15, "process-isolation")
    mounts = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if fields[4] in ("/", "/scratch"):
            mounts[fields[4]] = fields
    require("/" in mounts and "/scratch" in mounts and "ro" in mounts["/"][5].split(",") and
            {"rw", "nodev", "nosuid", "noexec"} <= set(mounts["/scratch"][5].split(",")) and
            mounts["/scratch"][mounts["/scratch"].index("-") + 1] == "tmpfs",
            15, "mount-isolation")
    require(not any(os.environ.get(key) for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY",
                                                   "https_proxy", "ALL_PROXY", "all_proxy")),
            12, "proxy")
    os.umask(0o077)
    work = Path("/scratch")
    os.chdir(work)
    return work


def main():
    work = isolation()
    qualify_verifier(work)
    network = Transport()
    gpg, rpmdb = key_setup(network, work)
    binary, binary_header = acquire_package(network, work, BINARY, gpg, rpmdb)
    modules(binary)
    binary.unlink()
    source, source_header = acquire_package(network, work, SOURCE, gpg, rpmdb)
    commit = gather_build(network, {BINARY.arch: binary_header, SOURCE.arch: source_header})
    complete_source(network, work, source, commit)
    emit("collected", requests=network.count, next_gate="independent-source-config-review")
