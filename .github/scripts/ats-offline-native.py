"""Minimal disconnected DNF, RPM and trust-tool qualification."""

import ctypes
import hashlib
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile

ROOT = Path("/scratch")
MIB = 1024**2
WRITABLE = {"/scratch": 256 * MIB, "/var/tmp": 32 * MIB, "/tmp": 32 * MIB}
KEYS = {
    "AlmaLinux-10": (
        "de57c3c0a2dcde88ff5b894e74335f55a0ec074815f36d472270d937c16f077b",
        "EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572",
    ),
    "EPEL-10": (
        "de390fc168eae5ab2852e9e93d34a0b9ddf05cf9ce90ee28d97de26a4b1f6b93",
        "7D8D15CBFC4E62688591FB2633D98517E37ED158",
    ),
}
ENV = {"PATH": "/usr/bin:/bin", "HOME": str(ROOT), "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
TOOLS = (
    "dnf", "rpm", "rpmkeys", "rpm2cpio", "gpg", "gpgconf", "gpg-agent", "python3",
)


class Blocked(RuntimeError):
    """The container cannot qualify safely."""


def require(condition, stage, field, value="missing-or-mismatch"):
    if not condition:
        raise Blocked(f"stage={stage} field={field} value={value}")


def mount_records(lines):
    records = {}
    for line in lines:
        left, right = line.split(" - ", 1)
        fields = left.split()
        records[fields[4]] = (right.split()[0], set(fields[5].split(",")))
    return records


def verify_mounts(mounts, capacity, writable):
    require("ro" in mounts["/"][1], "isolation", "read_only_root")
    for path, cap in WRITABLE.items():
        kind, opts = mounts.get(path, ("", set()))
        require(kind == "tmpfs" and {"rw", "nodev", "nosuid", "noexec"} <= opts,
                "isolation", path + "_mount_options")
        actual = capacity(path)
        require(0 < actual <= cap and writable(path), "isolation", path + "_bytes", actual)
    virtual = {"/proc": "proc", "/dev/pts": "devpts", "/dev/mqueue": "mqueue"}
    for path, (kind, opts) in mounts.items():
        if "rw" not in opts or path in WRITABLE:
            continue
        if path == "/dev":
            require(kind == "tmpfs" and 0 < capacity(path) <= 64 * MIB and not writable(path),
                    "isolation", "device_tmpfs")
        else:
            # devpts and mqueue expose kernel objects within private namespaces.
            require(virtual.get(path) == kind and (path != "/proc" or not writable(path)),
                    "isolation", "unexpected_rw_mount", path)
    require("/dev/shm" not in mounts, "isolation", "ipc_shared_memory")
    for path in ("/etc/hosts", "/etc/hostname", "/etc/resolv.conf"):
        if path in mounts:
            require("ro" in mounts[path][1], "isolation", path)


def capacity(path):
    vfs = os.statvfs(path)
    return vfs.f_frsize * vfs.f_blocks


def verify_status(status):
    for kind in ("Inh", "Prm", "Eff", "Bnd", "Amb"):
        require(status.get("Cap" + kind) == "0000000000000000", "isolation", "Cap" + kind)
    require(status.get("NoNewPrivs") == "1" and status.get("Seccomp") == "2",
            "isolation", "nnp_seccomp")


def isolation():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 65534
            and set(os.getgroups()) <= {65534} and os.uname().machine == "x86_64",
            "isolation", "user_group_arch")
    status = {key: value.strip() for key, value in
              (line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())}
    verify_status(status)
    mounts = mount_records(Path("/proc/self/mountinfo").read_text().splitlines())
    verify_mounts(mounts, capacity, lambda p: os.access(p, os.W_OK))
    require(not Path("/var/run/docker.sock").exists(), "isolation", "docker_socket")
    require(set(os.listdir("/sys/class/net")) == {"lo"}, "isolation", "network_interfaces")
    for name in ("route", "ipv6_route"):
        rows = Path("/proc/net", name).read_text().splitlines()
        require(all(row.split()[0] in {"Iface", "lo"} or row.split()[-1] == "lo" for row in rows),
                "isolation", "network_" + name)
    cgroups = Path("/sys/fs/cgroup")
    require((cgroups / "pids.max").read_text().strip() == "64"
            and (cgroups / "memory.max").read_text().strip() == str(512 * MIB)
            and (cgroups / "memory.swap.max").read_text().strip() == "0",
            "isolation", "pids_memory_swap")
    quota, period = (cgroups / "cpu.max").read_text().split()
    require(quota.isdecimal() and period.isdecimal() and int(quota) == int(period) > 0,
            "isolation", "cpu_quota")
    release = Path("/etc/os-release").read_text().splitlines()
    require({'ID="almalinux"', 'VERSION_ID="10.3"', 'PLATFORM_ID="platform:el10"'} <= set(release),
            "image", "release")
    for path in WRITABLE:
        # Keep implicit DNF temp selection intact; verify each approved directory is usable.
        with tempfile.TemporaryFile(dir=path) as temp:
            temp.write(b"offline")
    print("isolation=pass uid=65534 gid=65534 network=none root=ro caps=0 nnp=1 seccomp=2"
          " scratch_mib=256 var_tmp_mib=32 tmp_mib=32 cpus=1 memory_mib=512 pids=64", flush=True)


def command(label, args, expected=None):
    try:
        result = subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=12, cwd=ROOT)
    except subprocess.TimeoutExpired:
        print(f"check={label} timeout_seconds=12", flush=True)
        return False
    except OSError as exc:
        print(f"check={label} exec_errno={exc.errno}", flush=True)
        return False
    output = result.stdout.strip()
    matched = expected is None or bool(expected(output))
    print(f"check={label} exit={result.returncode} contract_match={str(matched).lower()}", flush=True)
    # All commands operate on the pinned image and isolated configuration only.
    if label.endswith("-help") and result.returncode == 0:
        print("\n".join(line for line in output.splitlines()
                        if re.search(r"--(?:installed|qf|queryformat|source|resolve|alldeps|archlist)", line))[:2500])
    else:
        print((output + "\n" + result.stderr.strip()).strip()[:2500], flush=True)
    return result.returncode == 0 and matched


def inventory():
    for tool in TOOLS:
        require(os.access("/usr/bin/" + tool, os.X_OK), "native-tools", tool)
    for name in ("cache", "persist", "log", "empty-repos", "empty-vars", "gpg"):
        (ROOT / name).mkdir(mode=0o700)
    conf = ROOT / "offline.conf"
    conf.write_text("[main]\ncachedir=/scratch/cache\npersistdir=/scratch/persist\nlogdir=/scratch/log\n"
                    "reposdir=/scratch/empty-repos\nvarsdir=/scratch/empty-vars\n"
                    "plugins=1\nsslverify=1\ngpgcheck=1\nmax_parallel_downloads=1\nretries=1\n")
    dnf = ["/usr/bin/dnf", "-c", str(conf), "--cacheonly", "--disablerepo=*",
           "--disableplugin=*", "--enableplugin=download"]
    rpm = ["/usr/bin/rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{VENDOR}\n"]
    packages = ("dnf", "python3-dnf", "libdnf", "python3-libdnf", "librepo",
                "dnf-plugins-core", "python3-dnf-plugins-core", "rpm", "gnupg2", "libzstd",
                "python3", "ca-certificates", "almalinux-release", "almalinux-gpg-keys", "epel-release")
    checks = [
        ("native-package-identities", [*rpm, *packages], lambda s: all(line in s for line in (
            "dnf-4.20.0-28.el10.alma.1.noarch", "dnf-plugins-core-4.7.0-12.el10.noarch"))),
        ("dnf-version", [*dnf, "--version"], lambda s: s.splitlines()[:1] == ["4.20.0"]),
        ("repoquery-help", [*dnf, "repoquery", "--help"], lambda s: "--installed" in s and "--qf" in s),
        ("download-help", [*dnf, "download", "--help"],
         lambda s: all(flag in s for flag in ("--source", "--resolve", "--alldeps"))),
        ("enabled-repos", [*dnf, "-q", "repolist", "--enabled"],
         lambda s: s in {"", "No repositories available", "No repositories available."}),
        ("local-rpmdb", [*dnf, "-q", "repoquery", "--installed", "--qf",
                         "%{name}|%{epoch}|%{version}|%{release}|%{arch}|%{repoid}", "rpm"],
         lambda s: bool(re.fullmatch(r"rpm\|0\|4\.19\.1\.1\|[^|\n]+\|x86_64\|@System", s))),
        ("rpmkeys-version", ["/usr/bin/rpmkeys", "--version"], lambda s: "4.19.1.1" in s),
        ("gpg-version", ["/usr/bin/gpg", "--version"], lambda s: "2.4.5" in s),
    ]
    failed = [label for label, args, expected in checks if not command(label, args, expected)]
    for name, (digest, fingerprint) in KEYS.items():
        key = Path("/etc/pki/rpm-gpg/RPM-GPG-KEY-" + name)
        actual = hashlib.sha256(key.read_bytes()).hexdigest() if key.is_file() else "missing"
        print(f"key={name} sha256={actual}", flush=True)
        if actual != digest or not command("key-" + name, [
            "/usr/bin/gpg", "--no-options", "--batch", "--no-auto-key-retrieve",
            "--homedir", str(ROOT / "gpg"), "--with-colons", "--with-fingerprint",
            "--show-keys", str(key),
        ], lambda s: [line.split(":")[9] for line in s.splitlines() if line.startswith("fpr:")]
           == [fingerprint]):
            failed.append("key-" + name)
    bundle = "/etc/pki/tls/certs/ca-bundle.crt"
    require(ssl.create_default_context(cafile=bundle).cert_store_stats()["x509_ca"] > 0,
            "native-tools", "ca_bundle")
    version = ctypes.CDLL("/usr/lib64/libzstd.so.1").ZSTD_versionNumber()
    require(version == 10505, "native-tools", "zstd_abi", version)
    print(f"ca_bundle_sha256={hashlib.sha256(Path(bundle).read_bytes()).hexdigest()} zstd_abi={version}",
          flush=True)
    require(not failed, "native-tools", "failed_checks", ",".join(failed))


if __name__ == "__main__":
    try:
        isolation()
        inventory()
        print("native-qualification=pass", flush=True)
    except Blocked as exc:
        print(f"native-qualification=blocked {exc}", flush=True)
        sys.exit(1)
    except (OSError, ValueError, KeyError) as exc:
        print(f"native-qualification=blocked stage=isolation-or-inventory field=unexpected_input value={type(exc).__name__}",
              flush=True)
        sys.exit(1)
