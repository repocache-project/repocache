#!/usr/bin/env python3
"""Isolated native package reuse with independent HTTPS origin accounting."""
from __future__ import annotations

import contextlib
import datetime
import email.utils
import hashlib
import http.server
import json
import os
from pathlib import Path
import select
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import urllib.error
import urllib.request

import ci_server_signed_dynamic_repository_native as signed


LIFETIME = 20


class Origin:
    """Count requests and bytes written, independently of the cache log."""

    def __init__(self, base: Path, cert: Path, key: Path):
        self.policy = "relative"
        self.hits = []
        self.bodies = []
        self.stall = False
        self.resume = threading.Event()

        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(handler):
                self.hits.append(handler.path)
                if self.stall:
                    self.resume.wait(10)
                    return
                super().do_GET()

            def end_headers(handler):
                if self.policy == "relative":
                    handler.send_header("Cache-Control", f"public, max-age={LIFETIME}")
                else:
                    handler.send_header("Cache-Control", "public")
                    handler.send_header("Expires", email.utils.formatdate(
                        time.time() + LIFETIME, usegmt=True))
                super().end_headers()

            def copyfile(handler, source, outputfile):
                total = 0
                while chunk := source.read(65536):
                    total += outputfile.write(chunk)
                self.bodies.append((handler.path, total))

            def log_message(handler, *args):
                pass

        self.server = signed.native._GracefulTLSServer(
            ("127.0.0.1", 0),
            lambda *a, **kw: Handler(*a, directory=str(base), **kw),
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_port}/repo/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.resume.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)


@contextlib.contextmanager
def endpoint(config):
    with subprocess.Popen(
        ["/opt/package-cache.test", "-test.run=^TestNativeFixture$", "-test.timeout=6m"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        env={**os.environ, "TMPDIR": "/cache-fixture"},
    ) as process:
        try:
            process.stdin.write(json.dumps(config) + "\n")
            process.stdin.flush()
            if not select.select([process.stdout], [], [], 10)[0]:
                raise RuntimeError("fixture startup timeout")
            ready = process.stdout.readline(128).strip()
            if not ready.startswith("READY 127.0.0.1:"):
                raise RuntimeError("no loopback listener")
            yield ("https://" + ready.split()[1] + "/__repocache/repos/"
                   + config["Repository"] + "/")
        finally:
            process.stdin.close()
            try:
                code = process.wait(timeout=25)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if code:
                raise RuntimeError("fixture failed")


def require_refusal(url, ca, status=502):
    ctx = ssl.create_default_context(cafile=str(ca))
    try:
        with urllib.request.urlopen(url, context=ctx, timeout=9):
            raise AssertionError("unexpected package delivery")
    except urllib.error.HTTPError as error:
        if error.code != status or error.read():
            raise AssertionError("unexpected failure response") from error


def exercise(kind):
    signed.disposable_only(kind)
    with tempfile.TemporaryDirectory(prefix="signed-cache-") as tmp, contextlib.ExitStack() as stack:
        base = Path(tmp)
        root = base / "www"
        root.mkdir()
        repo = root / "repo"
        if kind == "apt":
            key = signed.native.apt_repository(base, package_transfer=True)
            package = repo / "pool/main/r/repocache-ci-probe/repocache-ci-probe_0.0.1_all.deb"
            marker = "dists/stable/InRelease"
        else:
            key, package, _, rpmdb = signed.signed_rpm._signed_fixture(base)
            marker = "repodata/repomd.xml"
        path = str(package.relative_to(repo))
        body = package.read_bytes()
        remote = "/repo/" + path
        origin_ca, origin_key = base / "origin.pem", base / "origin.key"
        front_ca, front_key = base / "front.pem", base / "front.key"
        for cert, private in ((origin_ca, origin_key), (front_ca, front_key)):
            signed.self_signed(shutil.which("openssl"), cert, private, "localhost")
        backend = Origin(root, origin_ca, origin_key)
        stack.callback(backend.close)

        def download(phase, url, ca, calls):
            client = base / phase
            client.mkdir()
            start, sent = len(backend.hits), len(backend.bodies)
            if kind == "apt":
                args = signed.apt_native_signed_download(client, url, ca, key, package)
            else:
                args = signed.dnf_native_signed_download(client, url, ca, key, package, rpmdb)
            hits = backend.hits[start:]
            transfers = [n for name, n in backend.bodies[sent:] if name == remote]
            if (hits.count(remote) != calls or transfers != [len(body)] * calls
                    or "/repo/" + marker not in hits):
                raise AssertionError(f"{phase} package calls={hits.count(remote)} "
                                     f"bytes={sum(transfers)} metadata={hits.count('/repo/' + marker)}")
            return args, hits.count(remote), sum(transfers)

        direct = [download(f"direct-{i}", backend.url, origin_ca, 1) for i in range(3)]
        for policy in ("relative", "absolute"):
            backend.policy = policy
            events = base / (policy + ".log")
            config = dict(
                Origin=backend.url, Repository="signed-" + kind, Generation=policy,
                Signer=hashlib.sha256(key.read_bytes()).hexdigest(),
                Package=path, SHA256=hashlib.sha256(body).hexdigest(),
                Metadata={str(f.relative_to(repo)): hashlib.sha256(f.read_bytes()).hexdigest()
                          for f in repo.rglob("*") if f.is_file() and f != package},
                Until=(datetime.datetime.now(datetime.timezone.utc)
                       + datetime.timedelta(minutes=6)).isoformat(),
                CA=str(origin_ca), Cert=str(front_ca), Key=str(front_key), Events=str(events),
            )
            with endpoint(config) as url:
                cold = download(policy + "-cold", url, front_ca, 1)
                expiry = time.monotonic() + LIFETIME + 1
                warm = download(policy + "-warm", url, front_ca, 0)
                time.sleep(max(0, expiry - time.monotonic()))
                expired = download(policy + "-expired", url, front_ca, 1)
                if events.read_text().splitlines() != ["MISS", "HIT", "MISS"]:
                    raise AssertionError("expected MISS HIT MISS")
                cached = [cold, warm, expired]
                print(f"Native {kind} {policy} MISS HIT MISS "
                      f"direct_requests={sum(x[1] for x in direct)} "
                      f"direct_body_bytes={sum(x[2] for x in direct)} "
                      f"cache_requests={sum(x[1] for x in cached)} "
                      f"cache_body_bytes={sum(x[2] for x in cached)}", flush=True)

                # Dedicated 64 MiB container tmpfs. External allocation must
                # suppress even a warm lookup, then release the original object.
                volume = Path("/cache-fixture")
                if not volume.is_mount() or shutil.disk_usage(volume).total != 64 << 20:
                    raise RuntimeError("expected isolated fixture mount")
                with tempfile.TemporaryFile(dir=volume) as external:
                    os.posix_fallocate(external.fileno(), 0, 32 << 20)
                    low = shutil.disk_usage(volume).free
                    if not 0 < low < 40 << 20:
                        raise AssertionError("pressure not observed")
                    download(policy + "-pressure", url, front_ca, 1)
                    if os.fstat(external.fileno()).st_size != 32 << 20:
                        raise AssertionError("unexpected external file change")
                high = shutil.disk_usage(volume).free
                if high <= 44 << 20:
                    raise AssertionError("no recovery margin")
                download(policy + "-restored", url, front_ca, 0)
                if events.read_text().splitlines() != ["MISS", "HIT", "MISS", "BYPASS", "HIT"]:
                    raise AssertionError("pressure did not bypass and resume")
                print(f"Native {kind} {policy} pressure BYPASS HIT "
                      f"free_low={low} free_recovered={high}", flush=True)

                # A warm valid object cannot establish refusal of changed bytes.
                # Force a direct full read with an explicit request directive.
                force = urllib.request.Request(url + path, headers={"Cache-Control": "no-cache"})
                start = len(backend.hits)
                try:
                    package.write_bytes(b"corrupt")
                    require_refusal(force, front_ca)
                finally:
                    package.write_bytes(body)
                backend.stall = True
                backend.resume.clear()
                try:
                    require_refusal(force, front_ca)
                finally:
                    backend.stall = False
                    backend.resume.set()
                if backend.hits[start:] != [remote, remote]:
                    raise AssertionError("no independent tamper and timeout requests")

                bad = repo / (marker if kind == "apt" else marker + ".asc")
                saved = bad.read_bytes()
                start = len(backend.hits)
                try:
                    bad.write_bytes(b"invalid ephemeral signature\n")
                    fresh = base / (policy + "-negative")
                    fresh.mkdir()
                    if kind == "apt":
                        (fresh / "partial").mkdir()
                        args = [(f"Dir::State::lists={fresh}"
                                 if a.startswith("Dir::State::lists=") else a) for a in cold[0]]
                        args.append("update")
                    else:
                        target = SimpleNamespace(origin=url)
                        args = signed.native.dnf_command(fresh, target, target, "negative",
                                                         ca_certificate=front_ca, metadata_key=key)
                    if (signed.subprocess_status(args)
                            or "/repo/" + str(bad.relative_to(repo)) not in backend.hits[start:]):
                        raise AssertionError("tampered signed metadata was not refused")
                finally:
                    bad.write_bytes(saved)
                before = len(backend.hits)
                require_refusal(url + path, front_ca, status=503)
                if len(backend.hits) != before:
                    raise AssertionError("retired generation contacted origin")
                print(f"Native {kind} {policy} retired generation refused", flush=True)
            # Recover from the verified original source with fresh manager state.
            download(policy + "-recovered", backend.url, origin_ca, 1)
            print(f"Native {kind} {policy} refusal and independent recovery passed", flush=True)


if __name__ == "__main__":
    exercise(sys.argv[1])
