#!/usr/bin/env python3
"""PR237 disposable VM: actual native APT/DNF install from a synthetic signed worker.

No real publisher signature, external trust anchor, daemon activation, or
package effects rollback is claimed. Entire root filesystem is a QEMU guest.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path("/root/pr237-synthetic-fixture")
STATE = Path("/var/lib/repocache/server")

def run(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv), capture_output=True, text=True, timeout=30, check=False,
        stdin=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )

def procfs_scan_diagnostic() -> str:
    """Mirror read-only kernel comm scan, output fixed failure classes only.

    Never log guest PIDs, names, command lines, credentials or /proc data.
    This function neither modifies production preflight nor supplies authority.
    """
    observed = 0
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                name = entry.name
                if (not name.isascii() or not name.isdecimal()
                        or name.startswith("0") or len(name) > 10):
                    continue
                observed += 1
                if observed > 65536:
                    return "TOO_MANY_PIDS"
                try:
                    fd = os.open("/proc/" + name + "/comm",
                                 os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                 | getattr(os, "O_CLOEXEC", 0))
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    return "COMM_OPEN_ERRNO_" + str(exc.errno)
                try:
                    try:
                        raw = os.read(fd, 64)
                        overflow = os.read(fd, 1)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        return "COMM_READ_ERRNO_" + str(exc.errno)
                    if not raw:
                        return "COMM_EMPTY"
                    if overflow:
                        return "COMM_SECOND_READ_NONEMPTY_FIRSTLEN_" + str(len(raw))
                    if len(raw) > 32:
                        return "COMM_TOO_LONG_LEN_" + str(len(raw))
                    value = raw.removesuffix(b"\\n")
                    if value == b"nginx" or value.startswith(b"nginx:"):
                        return "NGINX_PROCESS_PRESENT"
                finally:
                    os.close(fd)
        return "VALID_PROCESS_SCAN"
    except OSError as exc:
        return "PROC_SCAN_ERRNO_" + str(exc.errno)


def report(distribution: str) -> None:
    assert os.getresuid() == (0, 0, 0)
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    assert run("/usr/bin/systemd-detect-virt", "--vm").returncode == 0
    source = Path("/home/pr237ci/combined")
    sys.path[:0] = [str(source / "src"), str(source)]
    from scripts import install_native_root_worker, stage_native_root_worker
    from repocache.server_stock_nginx_package_owner_v1 import (
        inspect_stock_nginx_package_owner, inspect_stock_nginx_package_file_integrity,
    )
    from repocache.server_native_nginx_service_unit_v1 import inspect_native_nginx_unit
    from repocache.server_native_nginx_package_journal_v1 import (
        NATIVE_PENDING_NAME, NATIVE_COMPLETE_NAME,
    )

    pins = json.loads((ROOT / "pins.json").read_bytes())
    assert set(pins) == {"commit", "archive_sha256"}
    assets = ROOT / "assets"
    assert stage_native_root_worker.verify_installed_worker(assets, **pins)["status"] == "AUTHENTICATED_WORKER_FILES_MATCH"

    def native_observation() -> None:
        assert inspect_stock_nginx_package_owner()["native_package_db_owner_observed"] is True
        assert inspect_stock_nginx_package_file_integrity()["native_package_file_integrity_verified"] is True
        assert inspect_native_nginx_unit(distribution).code == "VENDOR_NGINX_UNIT_OBSERVED"
        assert run("/usr/sbin/nginx", "-t").returncode == 0
        enabled = run("/usr/bin/systemctl", "is-enabled", "nginx.service")
        active = run("/usr/bin/systemctl", "is-active", "nginx.service")
        assert (enabled.returncode, enabled.stdout.strip()) == (1, "disabled"), (enabled.returncode, enabled.stdout.strip())
        assert (active.returncode, active.stdout.strip()) == (3, "inactive"), (active.returncode, active.stdout.strip())
        print("PASS: audited native NGINX package and vendor unit; systemd disabled/inactive")

    pending = STATE / NATIVE_PENDING_NAME
    complete = STATE / NATIVE_COMPLETE_NAME
    assert STATE.is_dir()
    assert (STATE / ".state-v1.lock").is_file()
    assert run("/usr/bin/systemctl", "is-active", "repocache-control.socket").returncode != 0
    if len(sys.argv) != 3:
        raise AssertionError("usage: native-package guest distribution install|after")
    phase = sys.argv[2]
    if phase == "install":
        assert not Path("/usr/sbin/nginx").exists()
        assert not Path("/etc/nginx").exists()
        assert not pending.exists() and not complete.exists()
        doc = ROOT / "reviewed-install.json"
        raw = (source / "docs/examples/server-install-v1.json").read_bytes()
        fd = os.open(doc, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        digest = hashlib.sha256(raw).hexdigest()
        # Invalid input MUST be rejected before native package manager effects.
        try:
            install_native_root_worker.install_authenticated_native_nginx(
                assets, doc, "0" * 64, **pins,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Native package install accepted invalid document SHA")
        assert not Path("/usr/sbin/nginx").exists()
        assert not pending.exists() and not complete.exists()
        print("PASS: genuine installed-worker package entry refused tampered document pin before APT/DNF")

        # A valid but unsupported legacy state-v1 generation must not be
        # imported, repaired or silently replaced during the first v0.6
        # installation. Exercise the real signed-fixture installer and
        # protected root inode on BOTH booted distros, not only a mock.
        from repocache.server_protected_state_store_v1 import (
            STATE_NAME as LEGACY_STATE_NAME, validate_protected_state,
        )
        legacy = STATE / LEGACY_STATE_NAME
        assert not legacy.exists() and not legacy.is_symlink()
        legacy_state = {
            "state_schema_version": 1,
            "state_generation": 1,
            "configuration_sha256": "a" * 64,
            "repositories": [],
            "ownership_manifest": [],
        }
        validate_protected_state(legacy_state)
        legacy_raw = json.dumps(
            legacy_state, sort_keys=True, separators=(",", ":"),
        ).encode("ascii")
        legacy_fd = os.open(
            legacy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
        )
        with os.fdopen(legacy_fd, "wb") as stream:
            stream.write(legacy_raw)
            stream.flush()
            os.fsync(stream.fileno())
        legacy_info = legacy.lstat()
        try:
            try:
                install_native_root_worker.install_authenticated_native_nginx(
                    assets, doc, digest, **pins,
                )
            except ValueError as error:
                assert str(error) == (
                    "WORKER_PLACEMENT_NATIVE_PREPACKAGE_BOUNDARY_UNVERIFIED"
                ), str(error)
            else:
                raise AssertionError("Legacy v1 state was adopted as fresh v0.6")
            after_legacy = legacy.lstat()
            assert stat.S_ISREG(after_legacy.st_mode)
            assert (
                after_legacy.st_dev, after_legacy.st_ino,
                after_legacy.st_mtime_ns, after_legacy.st_uid, after_legacy.st_gid,
                stat.S_IMODE(after_legacy.st_mode),
            ) == (
                legacy_info.st_dev, legacy_info.st_ino,
                legacy_info.st_mtime_ns, legacy_info.st_uid, legacy_info.st_gid,
                stat.S_IMODE(legacy_info.st_mode),
            )
            assert legacy.read_bytes() == legacy_raw
            assert not Path("/usr/sbin/nginx").exists()
            assert not pending.exists() and not complete.exists()
            assert run("/usr/bin/systemctl", "is-active", "nginx.service").returncode != 0
        finally:
            # Remove only the fixed regular file we created inside the
            # disposable guest; never unlink an unexpected replacement.
            current = legacy.lstat()
            assert (
                stat.S_ISREG(current.st_mode)
                and (current.st_dev, current.st_ino)
                    == (legacy_info.st_dev, legacy_info.st_ino)
                and legacy.read_bytes() == legacy_raw
            ), "Legacy fixture unexpectedly replaced; refuse cleanup"
            legacy.unlink()
        assert not legacy.exists() and not legacy.is_symlink()
        print(
            "PASS: valid legacy v1 protected generation refused on booted "
            "host without package effects, journal or legacy-state mutation",
            flush=True,
        )

        # Native foreign-footprint refusal before any package command. The
        # guest starts without NGINX; this is a private, self-removed marker.
        foreign_dir = Path("/etc/nginx")
        assert not foreign_dir.exists() and not foreign_dir.is_symlink()
        foreign_dir.mkdir(mode=0o755)
        foreign = foreign_dir / "pr237-foreign-owner.conf"
        foreign_raw = b"# foreign NGINX configuration: never adopt\\n"
        fd = os.open(foreign, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(foreign_raw)
            stream.flush()
            os.fsync(stream.fileno())
        before_foreign = foreign.lstat()
        try:
            try:
                install_native_root_worker.install_authenticated_native_nginx(
                    assets, doc, digest, **pins,
                )
            except ValueError as error:
                # Pin the refusal class: an unrelated IO, signing or root
                # failure cannot masquerade as successful foreign-state denial.
                assert str(error) in (
                    "WORKER_PLACEMENT_NATIVE_PREPACKAGE_BOUNDARY_UNVERIFIED",
                    "WORKER_PLACEMENT_NATIVE_NGINX_FOREIGN_FOOTPRINT",
                ), str(error)
            else:
                raise AssertionError("Foreign NGINX ownership was adopted")
            after_foreign = foreign.lstat()
            assert stat.S_ISREG(after_foreign.st_mode)
            assert (after_foreign.st_dev, after_foreign.st_ino,
                    after_foreign.st_mtime_ns, after_foreign.st_uid,
                    stat.S_IMODE(after_foreign.st_mode)) == (
                before_foreign.st_dev, before_foreign.st_ino,
                before_foreign.st_mtime_ns, before_foreign.st_uid,
                stat.S_IMODE(before_foreign.st_mode),
            )
            assert foreign.read_bytes() == foreign_raw
            assert not Path("/usr/sbin/nginx").exists()
            assert not pending.exists() and not complete.exists()
            assert run("/usr/bin/systemctl", "is-active", "nginx.service").returncode != 0
        finally:
            # Only remove our own original inode, never another actor's file.
            if (foreign.is_file() and not foreign.is_symlink()
                    and foreign.lstat().st_ino == before_foreign.st_ino
                    and foreign.read_bytes() == foreign_raw):
                foreign.unlink()
            foreign_dir.rmdir()
        print("PASS: native foreign NGINX footprint refused without durable package journal, service effects or mutation", flush=True)

        # Print only fixed, redacted preflight codes from the REAL observers.
        # This does not bypass any native guard or modify host/package state.
        from repocache.server_install_v1 import parse_install_bytes
        from repocache.server_native_nginx_local_boundary_v1 import inspect_native_nginx_local_boundary
        from repocache.server_native_nginx_prepackage_state_v1 import (
            inspect_current_namespace_prepackage_state, PrepackageStateInspectionError,
        )
        from repocache.server_native_package_trust_v1 import _NATIVE, _trusted_key
        import sys as native_python
        boundary = inspect_native_nginx_local_boundary(
            os_release=Path("/usr/lib/os-release").read_text(encoding="ascii"),
            python_version=native_python.version_info[:2], document=parse_install_bytes(raw),
        )
        print("native_prepackage_code=" + boundary.code, flush=True)
        print("native_prepackage_footprint=" + boundary.footprint_code, flush=True)
        if boundary.footprint_code == "NGINX_PROCESS_SCAN_UNVERIFIED":
            from repocache.server_native_nginx_ownership_v1 import _scan_nginx_process_footprint
            for diagnostic_index in range(3):
                print("native_real_proc_probe_" + str(diagnostic_index) + "="
                      + _scan_nginx_process_footprint(), flush=True)
            print("native_first_proc_failure=" + procfs_scan_diagnostic(), flush=True)
        print("native_distro_signing_anchor_trusted=" + str(_trusted_key(_NATIVE[distribution][2])), flush=True)
        try:
            observed = inspect_current_namespace_prepackage_state()
            print("native_protected_state_code=" + observed["status"], flush=True)
        except PrepackageStateInspectionError as exc:
            print("native_protected_state_code=" + str(exc), flush=True)

        outcome = install_native_root_worker.install_authenticated_native_nginx(
            assets, doc, digest, **pins,
        )
        assert outcome["status"] == "AUTHENTICATED_NATIVE_NGINX_PACKAGE_INSTALLED"
        assert outcome["native_package_effects_reconciled"] is True
        assert outcome["authorizes_service_activation"] is False
        assert not pending.exists() and complete.is_file()
        info = complete.stat()
        assert info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600
        native_observation()
        cache_parent = Path("/var/cache/nginx")
        cache_info = cache_parent.lstat()
        assert stat.S_ISDIR(cache_info.st_mode)
        assert cache_info.st_uid == 0 and cache_info.st_gid == 0
        assert stat.S_IMODE(cache_info.st_mode) == 0o755
        assert not cache_parent.is_symlink()
        print("PASS: native installer provisioned exact owned nginx cache sandbox mount target before completion", flush=True)
        existing = complete.read_bytes()
        try:
            install_native_root_worker.install_authenticated_native_nginx(
                assets, doc, digest, **pins,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Second fresh native install accepted instead of refusing")
        assert complete.read_bytes() == existing and not pending.exists()
        (ROOT / "native-completed-sha256.txt").write_text(hashlib.sha256(existing).hexdigest() + "\n")
        print("PASS: actual signed-source native APT/DNF NGINX package installer, durable completion receipt, duplicate refusal")
        print("native_completed_sha256=" + hashlib.sha256(existing).hexdigest())
    elif phase == "after":
        assert not pending.exists() and complete.is_file()
        original = (ROOT / "native-completed-sha256.txt").read_text().strip()
        assert len(original) == 64
        assert hashlib.sha256(complete.read_bytes()).hexdigest() == original
        native_observation()
        cache_info = Path("/var/cache/nginx").lstat()
        assert stat.S_ISDIR(cache_info.st_mode)
        assert (cache_info.st_uid, cache_info.st_gid, stat.S_IMODE(cache_info.st_mode)) == (0, 0, 0o755)
        assert stage_native_root_worker.verify_installed_worker(assets, **pins)["status"] == "AUTHENTICATED_WORKER_FILES_MATCH"
        for name in ("repocache-control.socket", "repocache-control.service"):
            assert run("/usr/bin/systemctl", "is-active", name).returncode != 0
        print("PASS: actual native APT/DNF completion persisted across kernel reboot; no NGINX or REPOCACHE autostart")
        if (ROOT / "fresh-dedicated-policy.json").is_file():
            assert distribution == "almalinux"
            from contextlib import ExitStack
            from scripts.ci_selinux_nginx_egress_guest import guard, verify_fixed_loaded_policy
            from repocache.server_protected_namespace_bootstrap_v1 import (
                _DEDICATED_WORKER_CLAIM, _require_dedicated_worker_claim, _DEDICATED_PUBLIC_CONTEXT,
            )
            from repocache.server_protected_state_store_v1 import _locked
            from repocache.server_protected_state_inspect_v1 import _walk
            guard()
            policy = json.loads((ROOT / "fresh-dedicated-policy.json").read_bytes())
            assert verify_fixed_loaded_policy(policy["compiled_policy_sha256"]) == policy["compiled_policy_sha256"]
            payloads, receipt = stage_native_root_worker._authenticated_payloads(assets, **pins, system=None)
            assert stage_native_root_worker._signed_owned_policy_from_worker(
                payloads[stage_native_root_worker.WORKER])["policy_sha256"] == policy["policy_sha256"]
            digest = hashlib.sha256(stage_native_root_worker._json_line(receipt)).hexdigest()
            with ExitStack() as stack:
                rootfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                stack.callback(os.close, rootfd)
                statefd = stack.enter_context(_locked(rootfd, 0))
                public, chain = _walk(rootfd, ("var", "lib", "repocache", "public"), stack, 0)
                _require_dedicated_worker_claim(rootfd, chain[-2][2], statefd, public, digest)
                assert not os.listdir(public)
                assert hashlib.sha256((STATE / _DEDICATED_WORKER_CLAIM).read_bytes()).hexdigest() == (
                    ROOT / "fresh-dedicated-claim-sha256.txt").read_text().strip()
            assert not Path("/etc/nginx/repocache.d").exists()
            assert not (STATE / "state-v2.json").exists()
            assert not (STATE / ".admin-candidate-v2.json").exists()
            print("PASS: fresh dedicated claim, exact signed worker, loaded policy and DNF receipt persist across real reboot; catalog withdrawn")
            native = install_native_root_worker
            executable = native._stage_authenticated_native_executable_candidate(
                assets, **pins, dedicated_selinux=True)
            assert executable["service_active"] is False
            assert executable["service_enabled"] is False
            assert executable["dedicated_executable_label_observed"] is True
            executable_sha = executable["receipt_sha256"]
            bootstrap = native._prepare_authenticated_initial_dedicated_bootstrap
            config = Path("/etc/nginx/repocache.d/repocache.conf")
            try:
                bootstrap(assets, **pins, executable_receipt_sha256="0" * 64)
            except stage_native_root_worker.WorkerStageError:
                pass
            else:
                raise AssertionError("Foreign executable receipt accepted")
            assert not config.parent.exists()
            prepared = bootstrap(assets, **pins, executable_receipt_sha256=executable_sha)
            assert prepared["status"] == "OWNED_DEDICATED_BOOTSTRAP_PREPARED"
            assert prepared["authorizes_nginx_activation"] is False
            assert prepared["authorizes_catalog_publication"] is False
            assert prepared["authorizes_systemctl"] is False
            assert config.read_bytes() == payloads[stage_native_root_worker.CONFIG]
            assert hashlib.sha256(config.read_bytes()).hexdigest() == prepared["bootstrap_sha256"]
            assert os.getxattr(config, "security.selinux").rstrip(b"\0") == _DEDICATED_PUBLIC_CONTEXT
            again = bootstrap(assets, **pins, executable_receipt_sha256=executable_sha)
            assert again == prepared
            assert (config.stat().st_dev, config.stat().st_ino) == tuple(prepared["main_identity"])
            assert not (STATE.parent / "public/catalog.json").exists()
            assert not (STATE / "state-v2.json").exists()
            for service in ("repocache-nginx.service", "nginx.service"):
                assert run("/usr/bin/systemctl", "is-active", service).returncode == 3
                assert run("/usr/bin/systemctl", "is-enabled", service).returncode == 1
            print("PASS: exact signed inert dedicated bootstrap installed after DNF reboot, foreign receipt refused, exact repeat, catalog withdrawn")

            # Synthetic operator input for generation one, not a publisher
            # acceptance or a service activation. All routes remain disabled.
            from scripts.ci_pr237_native_socket_guest import synthetic_local_tls
            from repocache import server_native_v2_transaction_v1 as tx

            synthetic_local_tls(distribution, dedicated=True)
            document = json.loads((ROOT / "reviewed-install.json").read_bytes())
            assert document["expected_state_generation"] == 0
            assert document["deployment"]["listen"]["bind_address"] == "127.0.0.1"
            assert all(row["desired_state"] == "disabled" for row in document["repositories"])
            document["deployment"]["paths"]["generated_include"] = tx._OWNED_INCLUDE_PATH
            reviewed = ROOT / "reviewed-fresh-dedicated.json"
            proposal = ROOT / "reviewed-fresh-dedicated-proposal.json"
            fd = os.open(reviewed, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(document).encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            candidate = native.prepare_authenticated_proposal(
                assets, reviewed, proposal, **pins,
                decision_sha256=hashlib.sha256(reviewed.read_bytes()).hexdigest())
            proposal_sha = candidate["proposed_state_sha256"]
            assert candidate["requires_operator_review"] is True
            assert candidate["authorizes_service_activation"] is False
            staged = native.stage_authenticated_proposal(
                assets, proposal, **pins, proposal_sha256=proposal_sha)
            assert staged["expected_generation"] == 0
            assert staged["authorizes_service_activation"] is False
            assert native.stage_authenticated_proposal(
                assets, proposal, **pins, proposal_sha256=proposal_sha) == staged
            wal = STATE / tx._OWNED_WAL
            catalog = STATE.parent / "public" / tx._CATALOG
            manifest = STATE / tx._OWNED_MANIFEST
            generation = STATE / "state-v2.json"
            assert not any(path.exists() for path in (wal, catalog, manifest, generation))
            assert verify_fixed_loaded_policy(policy["compiled_policy_sha256"]) == policy["compiled_policy_sha256"]
            try:
                native._stage_authenticated_initial_dedicated_generation(
                    assets, **pins, executable_receipt_sha256=executable_sha,
                    proposal_sha256="0" * 64)
            except stage_native_root_worker.WorkerStageError:
                pass
            else:
                raise AssertionError("Foreign initial proposal accepted")
            assert not any(path.exists() for path in (wal, catalog, manifest, generation))
            assert config.read_bytes() == payloads[stage_native_root_worker.CONFIG]
            first = native._stage_authenticated_initial_dedicated_generation(
                assets, **pins, executable_receipt_sha256=executable_sha,
                proposal_sha256=proposal_sha)
            assert first["status"] == "OWNED_INITIAL_INSTALLED_GENERATION_STAGED"
            assert first["proposal_sha256"] == proposal_sha
            assert first["catalog_withdrawn"] is True and first["recovery_required"] is True
            assert hashlib.sha256(wal.read_bytes()).hexdigest() == first["wal_sha256"]
            assert hashlib.sha256(manifest.read_bytes()).hexdigest() == first["generation_manifest_sha256"]
            assert hashlib.sha256(generation.read_bytes()).hexdigest() == proposal_sha
            assert not catalog.exists()
            restored = native._restore_authenticated_initial_dedicated_generation(
                assets, **pins, executable_receipt_sha256=executable_sha,
                wal_sha256=first["wal_sha256"])
            assert restored["status"] == "OWNED_INITIAL_INSTALLED_BOOTSTRAP_RESTORED"
            assert restored["catalog_withdrawn"] is True and restored["recovery_required"] is False
            assert not any(path.exists() for path in (wal, catalog, manifest, generation))
            assert config.read_bytes() == payloads[stage_native_root_worker.CONFIG]
            assert verify_fixed_loaded_policy(policy["compiled_policy_sha256"]) == policy["compiled_policy_sha256"]
            for service in ("repocache-nginx.service", "nginx.service"):
                assert run("/usr/bin/systemctl", "is-active", service).returncode == 3
                assert run("/usr/bin/systemctl", "is-enabled", service).returncode == 1
            print("PASS: initial dedicated installed generation staged under exact WAL and restored to stopped bootstrap; catalog stayed withdrawn")

            # Exercise the real installed first-generation phases, without
            # synthesizing or replacing a protected receipt. Keep the initial
            # WAL and catalog withdrawal through an actual kernel reboot.
            first = native._stage_authenticated_initial_dedicated_generation(
                assets, **pins, executable_receipt_sha256=executable_sha,
                proposal_sha256=proposal_sha)
            pending = dict(executable_receipt_sha256=executable_sha,
                           generation_manifest_sha256=first["generation_manifest_sha256"],
                           wal_sha256=first["wal_sha256"])
            def phase(action, **extra):
                guard()
                observed = native._authenticated_initial_dedicated_pending(
                    assets, **pins, action=action, recovery_pins={**pending, **extra})
                assert observed["wal_sha256"] == pending["wal_sha256"]
                assert observed["generation_manifest_sha256"] == pending["generation_manifest_sha256"]
                assert observed["recovery_required"] is True and observed["catalog_withdrawn"] is True
                assert not catalog.exists() and hashlib.sha256(wal.read_bytes()).hexdigest() == pending["wal_sha256"]
                assert hashlib.sha256(generation.read_bytes()).hexdigest() == proposal_sha
                for service in ("repocache-nginx.service", "nginx.service"):
                    assert run("/usr/bin/systemctl", "is-active", service).returncode == 3
                    assert run("/usr/bin/systemctl", "is-enabled", service).returncode == 1
                return observed

            from repocache.server_native_nginx_executable_v1 import _kernel_policy_observation
            from repocache.server_native_nginx_effective_unit_v1 import _NAMESPACE_PROFILE_RECEIPT
            from repocache.server_native_egress_candidate_v1 import _BOOT_EGRESS_RECEIPT
            kernel = _kernel_policy_observation(include_policy=True)
            assert _kernel_policy_observation(include_policy=True) == kernel
            profile = phase("profile")
            assert profile["status"] == "OWNED_DEDICATED_PROFILE_STAGED"
            pending["profile_receipt_sha256"] = profile["receipt_sha256"]
            assert hashlib.sha256((STATE / _NAMESPACE_PROFILE_RECEIPT).read_bytes()).hexdigest() == pending["profile_receipt_sha256"]
            loaded = phase("load")
            assert loaded["status"] == "OWNED_DEDICATED_PROFILE_LOADED"
            # systemd can lazily load the stopped unit with the exact new
            # drop-in before the explicit load phase. Only reload if needed;
            # both paths must prove the loaded profile and stopped services.
            assert loaded["profile_loaded"] is True
            assert type(loaded["daemon_reloaded"]) is bool
            print("PASS: loaded initial profile; daemon-reload needed:",
                  loaded["daemon_reloaded"])
            assert phase("load") == {**loaded, "daemon_reloaded": False}
            boot = phase("boot")
            assert boot["status"] == "NATIVE_EGRESS_BOOT_RECEIPT_VERIFIED"
            assert boot["initial_resources_verified"] is True
            assert hashlib.sha256((STATE / _BOOT_EGRESS_RECEIPT).read_bytes()).hexdigest() == boot["receipt_sha256"]
            assert _kernel_policy_observation(include_policy=True) == kernel
            # This is a fixture-only handoff, not an authority or runtime
            # receipt. Each later phase reauthenticates the signed inputs.
            handoff = dict(pending, previous_boot_receipt_sha256=boot["receipt_sha256"],
                           previous_boot_id=boot["boot_id"], proposal_sha256=proposal_sha,
                           previous_kernel_status_sha256=kernel["kernel_policy_status_sha256"])
            fd = os.open(ROOT / "fresh-dedicated-initial-phase.json",
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                json.dump(handoff, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            print("PASS: installed initial WAL profile, manager load, first boot namespace and stable kernel policy; stopped and withdrawn before reboot")
            return

        # Move one step closer to a genuine installed v2 lifecycle without
        # applying any candidate, starting the fixed control socket, or
        # granting production operator authorization.
        proposal = ROOT / "reviewed-initial-v2.json"
        prepared = install_native_root_worker.prepare_authenticated_proposal(
            assets, ROOT / "reviewed-install.json", proposal,
            decision_sha256="d" * 64, **pins,
        )
        assert prepared["status"] == "AUTHENTICATED_V2_PROPOSAL_PREPARED"
        assert prepared["state_generation"] == 1
        assert prepared["requires_operator_review"] is True
        assert prepared["authorizes_service_activation"] is False
        proposal_raw = proposal.read_bytes()
        proposed_sha = hashlib.sha256(proposal_raw).hexdigest()
        assert prepared["proposed_state_sha256"] == proposed_sha
        pending_proposal = STATE / ".admin-candidate-v2.json"
        assert not pending_proposal.exists()
        assert not (STATE / "state-v2.json").exists()
        try:
            install_native_root_worker.stage_authenticated_proposal(
                assets, proposal, proposal_sha256="0" * 64, **pins,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Unreviewed/mismatching proposed v2 SHA was accepted")
        assert not pending_proposal.exists() and not (STATE / "state-v2.json").exists()
        print("PASS: actual native signed-fixture proposal staging refuses an incorrect reviewed digest")

        staged = install_native_root_worker.stage_authenticated_proposal(
            assets, proposal, proposal_sha256=proposed_sha, **pins,
        )
        assert staged == {
            "status": "AUTHENTICATED_V2_PROPOSAL_STAGED",
            "proposed_state_sha256": proposed_sha,
            "expected_generation": 0,
            "authorizes_service_activation": False,
        }
        envelope_before = pending_proposal.read_bytes()
        info_before = pending_proposal.stat()
        repeated = install_native_root_worker.stage_authenticated_proposal(
            assets, proposal, proposal_sha256=proposed_sha, **pins,
        )
        assert repeated == staged
        info_after = pending_proposal.stat()
        assert pending_proposal.read_bytes() == envelope_before
        assert (info_before.st_ino, info_before.st_mtime_ns) == (
            info_after.st_ino, info_after.st_mtime_ns
        )
        assert not (STATE / "state-v2.json").exists()
        assert not (STATE / ".state-v2-native.pending").exists()
        assert hashlib.sha256(complete.read_bytes()).hexdigest() == original
        for name in ("nginx.service", "repocache-control.service", "repocache-control.socket"):
            assert run("/usr/bin/systemctl", "is-active", name).returncode != 0
        # Exercise the REAL root-owned completed-receipt parser against the
        # fixed installed namespace after reboot, not a mocked JSON fixture.
        # A corrupted package audit must never be promoted to trust.
        from repocache.server_protected_state_store_v1 import _locked
        from repocache.server_native_nginx_package_journal_v1 import (
            _read_completed_native_install_under_lock, NativePackageJournalError,
        )
        from repocache.server_native_v2_transaction_v1 import (
            _require_audited_native_package_for_activation, NativeV2TransactionError,
        )
        rootfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with _locked(rootfd, 0) as directory:
                validated = _read_completed_native_install_under_lock(
                    directory, owner_uid=0, distribution=distribution,
                )
                assert validated is not None
                assert validated["native_package_file_integrity_verified"] is True
                assert validated["booted_native_service_verified"] is False
                assert validated["publisher_artifact_verified"] is False
                _require_audited_native_package_for_activation(
                    directory, distribution=distribution,
                )
        finally:
            os.close(rootfd)
        original_receipt = complete.read_bytes()
        initial_receipt_stat = complete.stat()
        original_proposal = pending_proposal.read_bytes()
        original_proposal_stat = pending_proposal.stat()
        try:
            # Keep ownership/mode/inode unchanged, alter only semantic bytes.
            altered = original_receipt.replace(
                b'"native_package_file_integrity_verified":true',
                b'"native_package_file_integrity_verified":false', 1,
            )
            assert altered != original_receipt
            complete.write_bytes(altered)
            rootfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                with _locked(rootfd, 0) as directory:
                    try:
                        _read_completed_native_install_under_lock(
                            directory, owner_uid=0, distribution=distribution,
                        )
                    except NativePackageJournalError as error:
                        assert str(error) == "NATIVE_COMPLETION_RECEIPT_INVALID"
                    else:
                        raise AssertionError("Corrupted real native completion receipt accepted")
                    try:
                        _require_audited_native_package_for_activation(
                            directory, distribution=distribution,
                        )
                    except (NativeV2TransactionError, NativePackageJournalError) as error:
                        # The legacy-state gate checks the same protected
                        # receipt before the activation gate catches it. Both
                        # are fail-closed, and neither may mutate any resource.
                        assert str(error) in (
                            "NATIVE_COMPLETION_RECEIPT_INVALID",
                            "NATIVE_V2_NATIVE_PACKAGE_PROVENANCE_UNVERIFIED",
                        )
                    else:
                        raise AssertionError("Real native APPLY/RELOAD audit gate accepted a corrupted package receipt")
            finally:
                os.close(rootfd)
            assert pending_proposal.read_bytes() == original_proposal
            assert not (STATE / "state-v2.json").exists()
            assert not (STATE / ".state-v2-native.pending").exists()
        finally:
            complete.write_bytes(original_receipt)
        restored_receipt_stat = complete.stat()
        assert (restored_receipt_stat.st_ino, restored_receipt_stat.st_uid,
                restored_receipt_stat.st_gid, stat.S_IMODE(restored_receipt_stat.st_mode)) == (
                    initial_receipt_stat.st_ino, 0, 0, 0o600
                )
        assert pending_proposal.read_bytes() == original_proposal
        assert pending_proposal.stat().st_ino == original_proposal_stat.st_ino
        assert hashlib.sha256(complete.read_bytes()).hexdigest() == original
        rootfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with _locked(rootfd, 0) as directory:
                assert _read_completed_native_install_under_lock(
                    directory, owner_uid=0, distribution=distribution,
                ) is not None
                _require_audited_native_package_for_activation(
                    directory, distribution=distribution,
                )
        finally:
            os.close(rootfd)
        native_observation()
        print("PASS: real post-reboot completed-package receipt corruption rejected under protected lock; existing staged proposal and service preserved")
        print("PASS: actual signed-fixture reviewed v2 proposal staged idempotently on booted host, without state commit or service activation")
        print("NOT VERIFIED: actual package-manager interruption recovery, publisher release signing, v2 activation")
    elif phase == "fresh-finalize":
        assert distribution == "almalinux"
        from scripts.ci_selinux_nginx_egress_guest import guard, verify_fixed_loaded_policy
        from repocache import server_native_v2_transaction_v1 as tx
        from repocache.server_native_nginx_executable_v1 import _kernel_policy_observation
        from repocache.server_native_egress_candidate_v1 import (
            _BOOT_EGRESS_RECEIPT, _BOOT_EGRESS_HISTORY_PREFIX, _current_boot_id,
        )
        guard()
        native = install_native_root_worker
        saved = json.loads((ROOT / "fresh-dedicated-initial-phase.json").read_bytes())
        assert set(saved) == {"executable_receipt_sha256", "profile_receipt_sha256",
                              "generation_manifest_sha256", "wal_sha256",
                              "previous_boot_receipt_sha256", "previous_boot_id",
                              "proposal_sha256", "previous_kernel_status_sha256"}
        assert _current_boot_id() != saved["previous_boot_id"]
        policy = json.loads((ROOT / "fresh-dedicated-policy.json").read_bytes())
        assert verify_fixed_loaded_policy(policy["compiled_policy_sha256"]) == policy["compiled_policy_sha256"]
        kernel = _kernel_policy_observation(include_policy=True)
        assert kernel["kernel_policy_status_sha256"] != saved["previous_kernel_status_sha256"]
        assert not os.path.lexists("/run/netns/repocache-nginx")
        wal = STATE / tx._OWNED_WAL
        catalog = STATE.parent / "public" / tx._CATALOG
        manifest = STATE / tx._OWNED_MANIFEST
        generation = STATE / "state-v2.json"
        boot_path = STATE / _BOOT_EGRESS_RECEIPT
        pending = {key: saved[key] for key in ("executable_receipt_sha256", "profile_receipt_sha256",
                                              "generation_manifest_sha256", "wal_sha256")}
        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()
        def withdrawn(*, active=False):
            assert not catalog.exists()
            assert digest(wal) == pending["wal_sha256"]
            assert digest(manifest) == pending["generation_manifest_sha256"]
            assert digest(generation) == saved["proposal_sha256"]
            assert run("/usr/bin/systemctl", "is-active", "nginx.service").returncode == 3
            assert run("/usr/bin/systemctl", "is-enabled", "nginx.service").returncode == 1
            assert run("/usr/bin/systemctl", "is-enabled", "repocache-nginx.service").returncode == 1
            assert run("/usr/bin/systemctl", "is-active", "repocache-nginx.service").returncode == (0 if active else 3)
            assert _kernel_policy_observation(include_policy=True) == kernel

        def phase_action(action, *, overrides=None):
            guard()
            return native._authenticated_initial_dedicated_pending(
                assets, **pins, action=action, recovery_pins={**pending, **(overrides or {})})

        native_observation()
        withdrawn()
        assert digest(boot_path) == saved["previous_boot_receipt_sha256"]
        rolled = phase_action("boot-rollover", overrides={
            "previous_boot_receipt_sha256": saved["previous_boot_receipt_sha256"]})
        assert rolled["boot_id"] == _current_boot_id()
        assert rolled["receipt_sha256"] != saved["previous_boot_receipt_sha256"]
        assert rolled["initial_resources_verified"] is True
        assert digest(STATE / (_BOOT_EGRESS_HISTORY_PREFIX + saved["previous_boot_id"])) == saved["previous_boot_receipt_sha256"]
        pending["boot_receipt_sha256"] = rolled["receipt_sha256"]
        assert digest(boot_path) == pending["boot_receipt_sha256"]
        assert phase_action("boot-resume") == rolled
        withdrawn()
        storage = phase_action("storage")
        assert storage["status"] == "OWNED_DEDICATED_INITIAL_WAL_STORAGE_PREPARED"
        withdrawn()
        runtime = phase_action("runtime")
        assert runtime["status"] == "OWNED_DEDICATED_INITIAL_WAL_RUNTIME_PREPARED"
        assert runtime["scratch_count"] == 5 and runtime["storage"] == storage["storage"]
        withdrawn()
        for key in ("boot_receipt_sha256", "wal_sha256"):
            try:
                phase_action("start", overrides={key: "0" * 64})
            except stage_native_root_worker.WorkerStageError:
                pass
            else:
                raise AssertionError("Foreign initial start pin accepted")
            withdrawn()
        try:
            started = phase_action("start")
        except Exception:
            print(run("/usr/bin/journalctl", "-u", "repocache-nginx.service",
                      "-n", "20", "--no-pager").stdout[-4000:], flush=True)
            raise
        assert started["status"] == "OWNED_DEDICATED_INITIAL_WAL_START_OBSERVED"
        assert started["catalog_observed"] is False and started["catalog_withdrawn"] is True
        assert started["service_storage_mounts_verified"] and started["service_scratch_mounts_verified"]
        withdrawn(active=True)

        def https_catalog():
            return subprocess.run(
                ["/usr/sbin/ip", "netns", "exec", "repocache-nginx",
                 "/usr/bin/python3", "-IS", "-B", "-c",
                 "import sys;sys.path.insert(0,'/home/pr237ci/combined');"
                 "from scripts.ci_pr237_native_socket_guest import https_response;"
                 "sys.stdout.buffer.write(https_response('/.well-known/repocache/catalog.json'))"],
                stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=15).stdout

        assert https_catalog().startswith(b"HTTP/1.1 404 ")
        print("PASS: first installed dedicated start after WAL boot rollover; verified TLS 404, service storage and scratch mounts, vendor stopped")
        try:
            phase_action("finish", overrides={"wal_sha256": "0" * 64})
        except stage_native_root_worker.WorkerStageError:
            pass
        else:
            raise AssertionError("Foreign initial finish pin accepted")
        withdrawn(active=True)
        assert https_catalog().startswith(b"HTTP/1.1 404 ")
        finished = native.activate_authenticated_native_nginx(assets, **pins)
        assert finished["nginx_active_verified"] and not finished["nginx_enabled_verified"]
        assert finished["status"] == "OWNED_DEDICATED_INITIAL_WAL_COMMIT_OBSERVED"
        assert finished["generation"] == 1 and finished["catalog_observed"] is True
        assert finished["recovery_required"] is False and not wal.exists()
        assert finished["main_pid"] == started["main_pid"]
        assert finished["listener_inode"] == started["listener_inode"]
        response = https_catalog()
        assert response.startswith(b"HTTP/1.1 200 ") and response.endswith(catalog.read_bytes())
        tracked = (manifest, generation, catalog, boot_path)
        before = [(digest(path), path.stat().st_ino, path.stat().st_mtime_ns) for path in tracked]
        again = native.activate_authenticated_native_nginx(assets, **pins)
        assert again["status"] == "OWNED_DEDICATED_COMMITTED_ACTIVE_VERIFIED"
        assert again["main_pid"] == started["main_pid"] and again["listener_inode"] == started["listener_inode"]
        assert again["nginx_active_verified"] and not again["nginx_enabled_verified"]
        assert not again["enablement_changed"]
        assert [(digest(path), path.stat().st_ino, path.stat().st_mtime_ns) for path in tracked] == before
        repeated = https_catalog()
        assert repeated.startswith(b"HTTP/1.1 200 ")
        assert repeated.split(b"\r\n\r\n", 1)[1] == response.split(b"\r\n\r\n", 1)[1]
        assert not wal.exists()
        assert run("/usr/bin/systemctl", "is-active", "nginx.service").returncode == 3
        assert _kernel_policy_observation(include_policy=True) == kernel
        print("PASS: first installed dedicated generation finalized, TLS 404 to 200, exact catalog and same-process repeat, no enablement")
    else:
        raise ValueError("Invalid phase")

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("debian", "almalinux"):
        raise SystemExit("Usage: synthetic-native-package.py debian|almalinux install|after|fresh-finalize")
    report(sys.argv[1])
