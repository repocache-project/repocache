"""Offline native verifier contracts. Concatenated after the collector definitions."""
import struct
import tempfile


def verifier_fixture_cpio(name, body, mode=0o100644):
    name = name.encode("ascii") + b"\0"
    values = (1, mode, 65534, 65534, 1, 0, len(body), 0, 0, 0, 0, len(name), 0)
    header = b"070701" + b"".join(f"{n:08x}".encode("ascii") for n in values) + name
    return header + b"\0" * (-len(header) % 4) + body + b"\0" * (-len(body) % 4)


def verifier_fixture_header(region, tags):
    data = bytearray()
    index = []
    for tag, kind, value in sorted(tags):
        if kind in (3, 4):
            data.extend(b"\0" * (-len(data) % (2 if kind == 3 else 4)))
        index.append(struct.pack(">IIII", tag, kind, len(data), len(value) if kind == 7 else 1))
        data.extend(value)
    region_offset = len(data)
    count = len(index) + 1
    data.extend(struct.pack(">IIiI", region, 7, -16 * count, 16))
    first = struct.pack(">IIII", region, 7, region_offset, 16)
    return b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", count, len(data)) + first + b"".join(index) + data


def write_verifier_fixture(work, gpg, fingerprint, run):
    name = "repocache-verifier-test"
    body = b"RepoCache synthetic non-executable fixture\n"
    archive = verifier_fixture_cpio("fixture.txt", body) + verifier_fixture_cpio("TRAILER!!!", b"", 0)
    payload = gzip.compress(archive, mtime=0)
    header_tags = [(1000, 6, name), (1001, 6, "1"), (1002, 6, "1"),
                   (1004, 9, "Synthetic verifier fixture"), (1005, 9, "Acquisition-free test data"),
                   (1014, 6, "MIT"), (1016, 9, "Test"), (1021, 6, "linux"),
                   (1022, 6, "x86_64"), (1124, 6, "cpio"), (1125, 6, "gzip"), (1126, 6, "9"),
                   (5092, 8, hashlib.sha256(payload).hexdigest())]
    tags = [(tag, kind, value.encode("ascii") + b"\0") for tag, kind, value in header_tags]
    tags.extend(((1106, 4, struct.pack(">I", 1)), (5093, 4, struct.pack(">I", 8))))
    tags.extend(((1028, 4, struct.pack(">I", len(body))),
                 (1030, 3, struct.pack(">H", 0o100644)),
                 (1035, 8, hashlib.sha256(body).hexdigest().encode("ascii") + b"\0"),
                 (1116, 4, struct.pack(">I", 0)), (1117, 8, b"fixture.txt\0"),
                 (1118, 8, b"/\0"), (5011, 4, struct.pack(">I", 8))))
    header = verifier_fixture_header(63, tags)
    header_file = work / "test.header"
    sign_file = work / "test.header.sig"
    header_file.write_bytes(header)
    run([*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
         "--local-user", fingerprint, "--output", str(sign_file), "--detach-sign", str(header_file)])
    sig_tags = [(1007, 4, struct.pack(">I", len(archive))),
                (273, 6, hashlib.sha256(header).hexdigest().encode("ascii") + b"\0")]
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 1, 1,
                       name.encode("ascii"), 1, 5, b"")
    for filename, signing in (("test-signed.src.rpm", True), ("test-unsigned.src.rpm", False)):
        signature = verifier_fixture_header(62, sig_tags + ([(268, 7, sign_file.read_bytes())] if signing else []))
        (work / filename).write_bytes(lead + signature + b"\0" * (-len(signature) % 8) + header + payload)
    return header_file, sign_file, body, archive


def verify_python_runtime():
    context = ssl.create_default_context()
    require(context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and
            context.cert_store_stats()["x509_ca"] > 0, 30, "python-ca-tls")
    sample = b"verifier"
    require(gzip.decompress(gzip.compress(sample)) == sample and
            bz2.decompress(bz2.compress(sample)) == sample and
            hashlib.sha256(b"abc").hexdigest() ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" and
            hashlib.sha512(b"abc").hexdigest() ==
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            30, "python-hash-compression")
    require(xml_tree(b"<fixture/>", 30).tag == "fixture" and
            rpc_reply(xmlrpc.client.dumps(("fixture",), methodresponse=True).encode()) == "fixture",
            30, "python-xml")


def verify_zstd_runtime():
    header = b"\x28\xb5\x2f\xfd\x20\x10"
    # Single-segment frame, last RLE block of sixteen bytes.
    frame = header + ((16 << 3) | 3).to_bytes(3, "little") + b"a"
    stream = ZstdStream(io.BytesIO(frame))
    try:
        require(stream.lib.ZSTD_versionNumber() == 10505 and
                stream.read(5) == b"a" * 5 and stream.read(16) == b"a" * 11 and
                stream.read(1) == b"", 30, "zstd-native-contract")
    finally:
        stream.close()
    for invalid in (frame[:-1], frame + frame, frame + b"x", b"unrecognized"):
        stream = ZstdStream(io.BytesIO(invalid))
        try:
            stream.read(64)
        except Blocked:
            continue
        finally:
            stream.close()
        raise Blocked(30, "zstd-accepted-invalid-frame")


def run_fixture_tool(args, *, check=True):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=25,
                            env=tool_env(), check=False)
    require(len(result.stdout) <= SMALL and len(result.stderr) <= SMALL, 30, "fixture-output")
    require(not check or result.returncode == 0, 30, "fixture-tool-status")
    return result


def verify_gpg_and_rpm_runtime(work):
    home = work / "g"
    home.mkdir(mode=0o700)
    gpg = gpg_base(home)
    try:
        run_fixture_tool([*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                          "--quick-generate-key", "RepoCache Synthetic Fixture", "rsa4096", "sign", "1d"])
        listing = command([*gpg, "--with-colons", "--list-keys"], 30, "fixture-key-list")
        fingerprints = [line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")]
        require(len(fingerprints) == 1 and re.fullmatch(r"[A-F0-9]{40}", fingerprints[0]),
                30, "fixture-fingerprint")
        fingerprint = fingerprints[0]
        pgp = work / "synthetic-public.asc"
        pgp.write_bytes(run_fixture_tool([*gpg, "--armor", "--export", fingerprint]).stdout)
        exported = command([*gpg, "--with-colons", "--with-fingerprint", "--show-keys", str(pgp)],
                           30, "fixture-key-show")
        verify_key_listing(exported, int(time.time()), fingerprint)
        header, sig, body, archive = write_verifier_fixture(work, gpg, fingerprint, run_fixture_tool)
        fresh = work / "public-only"
        fresh.mkdir(mode=0o700)
        verify = gpg_base(fresh)
        command([*verify, "--import", str(pgp)], 30, "fixture-public-import")
        gpg_report = command([*verify, "--status-fd", "1", "--verify", str(sig), str(header)],
                             30, "fixture-detached-verification")
        verify_detached_status(gpg_report, fingerprint)

        db = work / "rpmdb"
        db.mkdir()
        command([*rpmkeys(db), "--import", str(pgp)], 30, "fixture-rpm-import")
        signed = work / "test-signed.src.rpm"
        unsigned = work / "test-unsigned.src.rpm"
        check = [*rpmkeys(db), "--checksig", "--verbose"]
        output = command([*check, str(signed)], 30, "fixture-rpm-signed")
        verify_rpm_status(output, str(signed), fingerprint)
        for report, path, signer in (
            (output, signed, EPEL_KEY),
            (run_fixture_tool([*check, str(unsigned)], check=False).stdout.decode("ascii"), unsigned, fingerprint),
        ):
            try:
                verify_rpm_status(report, str(path), signer)
            except Blocked as error:
                require(error.reason == "positive-signature-and-digests-required",
                        30, "fixture-signature-refusal")
            else:
                raise Blocked(30, "fixture-accepted-invalid-signature")
        tampered = work / "tampered.src.rpm"
        data = bytearray(signed.read_bytes())
        data[-8] ^= 1
        tampered.write_bytes(data)
        require(run_fixture_tool([*check, str(tampered)], check=False).returncode != 0,
                30, "fixture-accepted-tampered-payload")

        query = "/usr/bin/rpm"
        fmt = "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCHSUFFIX}|%{SOURCERPM}|%{SHA256HEADER}"
        expected = "repocache-verifier-test|0|1|1|.src|(none)|" + hashlib.sha256(header.read_bytes()).hexdigest()
        require(command([query, "-qp", "--qf", fmt, str(signed)], 30, "fixture-rpm-query") == expected,
                30, "fixture-rpm-query-format")
        fmt = "%{FILEDIGESTALGO}|[%{FILENAMES}|%{FILEDIGESTS}|%{FILEMODES:octal}]"
        fields = command([query, "-qp", "--qf", fmt, str(signed)], 30, "fixture-rpm-file").split("|")
        require(len(fields) == 4 and fields[0] == "8" and fields[1].lstrip("/") == "fixture.txt" and
                fields[2] == hashlib.sha256(body).hexdigest() and int(fields[3], 8) == 0o100644,
                30, "fixture-rpm-file-format")
        with output_stream(["/usr/bin/rpm2cpio", str(signed)], (30, "fixture-cpio-command")) as stream:
            require(stream.read(len(archive) + 1) == archive, 30, "fixture-cpio-bytes")
    finally:
        run_fixture_tool(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                         check=False)


def qualify_verifier(work):
    inventory = native_tool_inventory()
    emit("tools", inventory=inventory)
    status = {}
    with tempfile.TemporaryDirectory(prefix="native-self-test-", dir=work) as directory:
        probes = (
            ("python-ssl-hashes-compression-xml", ("python3",), verify_python_runtime),
            ("native-zstd-and-refusals", ("python3", "libzstd.so.1"), verify_zstd_runtime),
            ("gnupg-and-rpm-native-contracts", ("gpg", "gpg-agent", "gpgconf", "rpm", "rpmkeys", "rpm2cpio"),
             lambda: verify_gpg_and_rpm_runtime(Path(directory))),
        )
        for label, dependencies, probe in probes:
            if not all(isinstance(inventory.get(name), dict) for name in dependencies):
                status[label] = "blocked-by-tool-inventory"
                continue
            try:
                probe()
                status[label] = "pass"
            except Blocked as error:
                status[label] = error.reason
            except (OSError, EOFError, ValueError, ImportError, AttributeError, IndexError,
                    subprocess.SubprocessError):
                status[label] = "unavailable-or-incompatible"
    emit("verification-environment", contracts=status)
    require(all(isinstance(value, dict) for value in inventory.values()) and
            all(value == "pass" for value in status.values()), 30, "verifier-qualification")

if __name__ == "__main__":
    try:
        main()
    except Blocked as error:
        print(json.dumps({"ats_provenance": "blocked", "code": error.gate, "reason": error.reason}),
              flush=True)
        raise SystemExit(error.gate) from None
    except (OSError, EOFError, ValueError, UnicodeError, ET.ParseError, tarfile.TarError,
            subprocess.SubprocessError):
        print('{"ats_provenance":"blocked","code":39,"reason":"invalid-data-or-tool-failure"}', flush=True)
        raise SystemExit(39) from None
