"""Static regression for optional CI path routing (not live ruleset evidence)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows"

CLIENT = (
    "client-atomic-sandbox.yml", "client-entry-approval-plan.yml",
    "client-entry-candidates.yml", "client-helper-preview.yml",
    "client-managed-registry.yml", "client-metadata-sandbox.yml",
    "client-native-fallback.yml", "client-shared-entry-atomic.yml",
    "client-source-preflight.yml", "client-transaction-metadata.yml",
)
REQUIRED = ("tests.yml", "offline-wheelhouse.yml", "upgrade-distros.yml")


def triggers(name):
    source = (WF / name).read_text(encoding="utf-8")
    return source.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]


def test_component_smokes_remain_manually_runnable_and_cover_shared_code():
    from scripts.ci_supplemental_test_impact import select

    for name in CLIENT:
        section = triggers(name)
        assert "  pull_request:" in section and "  workflow_dispatch:" in section, name
        assert "    types: [opened, synchronize, reopened]" in section
        assert "paths:" not in section and "paths-ignore:" not in section
        source = (WF / name).read_text(encoding="utf-8")
        assert "uses: ./.github/workflows/supplemental-test-impact.yml" in source
        assert "needs.impact.outputs.client != 'false'" in source

    # Every formerly path-filtered component must still run the client jobs.
    patterns = (
        ".github/workflows/client-*.yml", ".github/workflows/tests.yml",
        ".github/workflows/offline-wheelhouse.yml", ".github/workflows/upgrade-distros.yml",
        "client/**/*", "src/repocache/cli.py", "src/repocache/core.py",
        "src/repocache/catalog.py", "src/repocache/upgrade.py", "src/repocache/updater.py",
        "src/repocache/submission*.py", "scripts/*client*", "scripts/smoke_upgrade_distros.sh",
        "scripts/smoke_release_bundle.sh", "scripts/build_release.py", "tests/test_client*",
        "tests/test_cli*", "tests/conftest.py", "pyproject.toml", "deps/**/*",
    )
    for pattern in patterns:
        paths = [path for path in ROOT.glob(pattern) if path.is_file()
                 and "__pycache__" not in path.parts]
        assert paths, pattern
        for path in paths:
            assert select([("M", path.relative_to(ROOT).as_posix())]).client, path


def test_presign_operator_has_explicit_manual_and_component_runs():
    section = triggers("release-operator-native-presign.yml")
    assert "  pull_request:\n    # " in section
    assert "    paths:" in section
    assert "  workflow_dispatch:" in section and "  push:" in section
    assert "\'.github/workflows/**\'" not in section
    assert "\'src/repocache/**\'" not in section
    for path in (
        "'workstation/**'", "'src/repocache/signatures.py'",
        "'scripts/*sign*.py'", "'tests/test_release_operator*.py'",
        "'pyproject.toml'", "'.github/workflows/release-operator-native-presign.yml'",
    ):
        assert path in section


def test_nine_protected_checks_are_unfiltered_including_merge_group():
    for name in REQUIRED:
        section = triggers(name)
        assert "  pull_request:" in section and "  merge_group:" in section
        assert "paths:" not in section and "paths-ignore:" not in section
    tests = (WF / "tests.yml").read_text(encoding="utf-8")
    assert "Dependency Graph Security Gate" in tests
    assert "Native Dependency Security Gate" in tests


def test_fast_path_retains_release_and_host_proof():
    text = (ROOT / "docs/DEVELOPMENT_FAST_PATH.md").read_text(encoding="utf-8").lower()
    for required in (
        "nine required checks remain unfiltered", "not verified",
        "debian 13", "almalinux 10", "selinux enforcing",
        "separate explicit authorization",
    ):
        assert required in text
