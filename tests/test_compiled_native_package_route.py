"""Check package response attribution without running a native package manager."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ci_compiled_native_fallback as probe


@pytest.fixture(params=["/repo/pool/main/r/repocache-ci-probe/repocache-ci-probe_0.0.1_all.deb",
                        "/repo/" + probe.signed_rpm._RPM_NAME])
def path(request):
    return request.param


@pytest.mark.parametrize("phase", ["preferred", "recovery"])
def test_cache_package_is_required_after_healthy_metadata(path, phase):
    ok = ("GET", path, 200)
    probe._assert_package_route(phase, path, [ok], [])
    with pytest.raises(RuntimeError, match="PACKAGE_ROUTE"):
        probe._assert_package_route(phase, path, [], [ok])


@pytest.mark.parametrize("phase,status", [
    ("fallback", 503), ("missing-fallback", 404), ("timeout-fallback", None),
])
def test_unavailable_primary_allows_failed_attempts_and_requires_upstream(path, phase, status):
    ok = ("GET", path, 200)
    failed = [("GET", path, status)] if status else []
    probe._assert_package_route(phase, path, failed, [ok])
    with pytest.raises(RuntimeError, match="PACKAGE_ROUTE"):
        probe._assert_package_route(phase, path, [ok], [])


@pytest.mark.parametrize("phase", ["preferred", "fallback"])
def test_missing_partial_or_ambiguous_evidence_is_refused(path, phase):
    ok = ("GET", path, 200)
    for invalid in ([], [("GET", "/repo/repodata/repomd.xml", 200)],
                    [("GET", path + ".other", 200)], [("HEAD", path, 200)],
                    [("GET", path, 206)], [("GET", path, 404)]):
        with pytest.raises(RuntimeError, match="PACKAGE_ROUTE"):
            probe._assert_package_route(phase, path, invalid, invalid)
    for status in (200, 206):
        other = [("GET", path, status)]
        cache, upstream = ([ok], other) if phase == "preferred" else (other, [ok])
        with pytest.raises(RuntimeError, match="PACKAGE_ROUTE"):
            probe._assert_package_route(phase, path, cache, upstream)


@pytest.mark.parametrize("phase", ["both-failed", "unknown"])
def test_non_download_phases_cannot_be_accepted(path, phase):
    with pytest.raises(RuntimeError, match="PACKAGE_ROUTE"):
        probe._assert_package_route(phase, path, [], [("GET", path, 200)])
