"""Security contract for main-only dependency graph submission (#81).

Pure unit tests. The API is always mocked; no publisher token or network is
used, and no approved source/production files are modified.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re

import pytest
from scripts.ci_dependency_graph_submit_v05 import (
    GraphRefused, combine_snapshots, read_snapshots,
    submit, validate_snapshot,
)

ROOT = Path(__file__).resolve().parents[1]
SHA = "9" * 40
TARGETS = ("almalinux10-py312", "debian13-py313")


def _main_ref(sha=SHA):
    return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": sha}}


def _pins(role):
    lock = ROOT / "deps" / (role + "-wheels.lock")
    return {
        parts[0].replace("_", "-"): parts[1]
        for line in lock.read_text().splitlines()
        if (parts := line.split())
    }


def _graph(target):
    runtime = _pins("runtime")
    build = _pins("build")
    direct = {"rich", "textual", "typer"}
    manifests = {}
    for manifest, pins, roots, scope in (
        (f"deps/requirements-{target}.txt", runtime, direct, "runtime"),
        ("deps/requirements-build-v05.txt", build, set(build), "development"),
    ):
        data = {}
        for name, ver in sorted(pins.items()):
            purl = f"pkg:pypi/{name}@{ver}"
            data[purl] = {
                "package_url": purl,
                "relationship": "direct" if name in roots else "indirect",
                "scope": scope,
                "dependencies": [],
            }
        if scope == "runtime":
            # Explicit independent regression fixture from the actual
            # v0.5.0 verified wheel METADATA, not a synthetic 14-edge count.
            parents = {
                "typer": ("annotated-doc", "rich", "shellingham"),
                "rich": ("markdown-it-py", "pygments"),
                "textual": ("markdown-it-py", "mdit-py-plugins",
                            "platformdirs", "pygments", "rich",
                            "typing-extensions"),
                "markdown-it-py": ("linkify-it-py", "mdurl"),
                "mdit-py-plugins": ("markdown-it-py",),
            }
            for parent, children in parents.items():
                data[f"pkg:pypi/{parent}@{pins[parent]}"]["dependencies"] = sorted(
                    f"pkg:pypi/{child}@{pins[child]}" for child in children
                )
        manifests[manifest] = {
            "name": manifest, "file": {"source_location": manifest},
            "resolved": data,
        }
    return {
        "version": 0, "sha": SHA, "ref": "refs/heads/main",
        "job": {"id": SHA, "correlator": f"repocache-v05-wheelmeta-{target}"},
        "detector": {
            "name": "repocache-verified-wheel-metadata",
            "version": "0.1.0", "url": "https://github.com/repocache-project/repocache",
        },
        "scanned": "2026-11-01T00:00:00Z",
        "manifests": manifests,
    }


def test_exact_source_manifest_and_scoped_profiles_validate():
    graphs = [validate_snapshot(_graph(t), ROOT, t, SHA) for t in TARGETS]
    single = combine_snapshots(graphs)
    assert set(single["manifests"]) == {
        "deps/requirements-almalinux10-py312.txt",
        "deps/requirements-debian13-py313.txt",
        "deps/requirements-build-v05.txt",
    }
    assert single["job"]["correlator"] == "repocache-v05-wheelmeta-two-target"
    assert single["sha"] == SHA


@pytest.mark.parametrize("mutation", [
    "wrong-sha", "wrong-ref", "wrong-detector", "wrong-url", "wrong-manifest",
    "missing-package", "unknown-package", "bad-scope", "bad-relation",
    "out-of-lock-edge", "bad-edge-count", "bad-correlator",
    "substituted-in-lock-edge",
])
def test_tampered_snapshots_fail_closed(mutation):
    target = TARGETS[0]
    snap = _graph(target)
    man = snap["manifests"][f"deps/requirements-{target}.txt"]
    keys = sorted(man["resolved"])
    node = man["resolved"][keys[0]]
    if mutation == "wrong-sha":
        snap["sha"] = "0" * 40
    elif mutation == "wrong-ref":
        snap["ref"] = "refs/pull/206/merge"
    elif mutation == "wrong-detector":
        snap["detector"]["name"] = "unknown"
    elif mutation == "wrong-url":
        snap["detector"]["url"] = "https://attacker.invalid"
    elif mutation == "wrong-manifest":
        man["file"]["source_location"] = "../../evil"
    elif mutation == "missing-package":
        del man["resolved"][keys[0]]
    elif mutation == "unknown-package":
        man["resolved"]["pkg:pypi/evil@1.0.0"] = deepcopy(node)
    elif mutation == "bad-scope":
        node["scope"] = "development"
    elif mutation == "bad-relation":
        node["relationship"] = ("direct"
                                if node["relationship"] == "indirect" else "indirect")
    elif mutation == "out-of-lock-edge":
        node["dependencies"] = ["pkg:pypi/malicious@1.0.0"]
    elif mutation == "bad-edge-count":
        for record in man["resolved"].values():
            record["dependencies"] = []
    elif mutation == "bad-correlator":
        snap["job"]["correlator"] = "foreign-job"
    elif mutation == "substituted-in-lock-edge":
        # Demonstrated independent reviewer F-01: same 14 edges, PURLs,
        # reachability and package classification, but an invented edge.
        textual = man["resolved"]["pkg:pypi/textual@8.2.8"]["dependencies"]
        assert "pkg:pypi/rich@15.0.0" in textual
        textual.remove("pkg:pypi/rich@15.0.0")
        textual.append("pkg:pypi/shellingham@1.5.4")
        textual.sort()
        assert sum(len(d["dependencies"]) for d in man["resolved"].values()) == 14
    with pytest.raises(GraphRefused):
        validate_snapshot(snap, ROOT, target, SHA)


def test_build_manifest_conflict_refused():
    graphs = [_graph(t) for t in TARGETS]
    build = graphs[1]["manifests"]["deps/requirements-build-v05.txt"]["resolved"]
    key = next(iter(build))
    build[key]["scope"] = "runtime"
    with pytest.raises(GraphRefused, match="Conflicting build"):
        combine_snapshots(graphs)


def test_unprivileged_event_must_not_make_an_api_call(monkeypatch):
    graphs = [_graph(t) for t in TARGETS]
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_REF", "refs/pull/206/merge")
    monkeypatch.setenv("GITHUB_REPOSITORY", "repocache-project/repocache")
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("GITHUB_TOKEN", "dummy")
    import scripts.ci_dependency_graph_submit_v05 as module
    def forbid(*args):
        raise AssertionError("API should be unreachable")
    monkeypatch.setattr(module, "github_api", forbid)
    with pytest.raises(GraphRefused, match="outside exact main push"):
        submit(graphs, SHA)


def test_stale_main_refuses_submission_before_post(monkeypatch):
    graphs = [_graph(t) for t in TARGETS]
    for key, val in {
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "repocache-project/repocache", "GITHUB_SHA": SHA,
        "GITHUB_TOKEN": "mock-token",
    }.items():
        monkeypatch.setenv(key, val)
    import scripts.ci_dependency_graph_submit_v05 as module
    recorded = []
    def mock_api(token, path, payload=None):
        recorded.append((path, payload))
        return _main_ref("0" * 40)
    monkeypatch.setattr(module, "github_api", mock_api)
    with pytest.raises(GraphRefused, match="advanced"):
        submit(graphs, SHA)
    assert recorded == [("/repos/repocache-project/repocache/git/ref/heads/main", None)]


def test_exact_main_single_atomic_post(monkeypatch):
    graphs = [_graph(t) for t in TARGETS]
    for key, val in {
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "repocache-project/repocache", "GITHUB_SHA": SHA,
        "GITHUB_TOKEN": "mock-token",
    }.items():
        monkeypatch.setenv(key, val)
    import scripts.ci_dependency_graph_submit_v05 as module
    posts = []
    def mock_api(token, path, payload=None):
        if payload is None:
            assert path == "/repos/repocache-project/repocache/git/ref/heads/main"
            return _main_ref()
        posts.append((path, payload))
        return {"result": "SUCCESS"}
    monkeypatch.setattr(module, "github_api", mock_api)
    submit(graphs, SHA)
    assert len(posts) == 1
    assert posts[0][0].endswith("/dependency-graph/snapshots")
    assert len(posts[0][1]["manifests"]) == 3


def test_workflow_uses_strict_job_scoped_write_boundary():
    text = (ROOT / ".github/workflows/dependency-graph-submit-v05.yml").read_text()
    active = "\n".join(line for line in text.splitlines()
                       if not line.lstrip().startswith("#"))
    assert re.findall(r"^\s+contents: write$", active, flags=re.MULTILINE) == [
        "      contents: write"
    ]
    assert active.count("contents: read") == 4
    assert "pull_request_target:" not in active
    assert "workflow_run:" not in active
    assert "github.event_name == 'push'" in active
    assert "github.ref == 'refs/heads/main'" in active
    assert "persist-credentials: false" in active
    assert "github.token" in active
    assert "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in active
    assert "merge-multiple: true" in active
    assert "Preflight both real snapshot artifacts (read only)" in active
    assert "needs: [preflight]" in active
    assert active.count("python3 scripts/ci_dependency_graph_submit_v05.py") == 1
    preflight = active.split("  preflight:\n", 1)[1].split("  publish:\n", 1)[0]
    publish = active.split("  publish:\n", 1)[1]
    assert "snapshot_b64: ${{ steps.validate.outputs.snapshot_b64 }}" in preflight
    assert '--github-output "$GITHUB_OUTPUT"' in preflight
    assert "actions/checkout@" in preflight and "actions/download-artifact@" in preflight
    handoff = active.split("  handoff-verify:\n", 1)[1].split("  publish:\n", 1)[0]
    assert "contents: read" in handoff and "uses:" not in handoff
    assert "SNAPSHOT_B64: ${{ needs.preflight.outputs.snapshot_b64 }}" in handoff
    assert "uses:" not in publish
    assert "actions/checkout@" not in publish and "actions/download-artifact@" not in publish
    assert "SNAPSHOT_B64: ${{ needs.preflight.outputs.snapshot_b64 }}" in publish
    assert "python3 - <<'PY'" in publish
    assert 'response.get("result") == "SUCCESS"' in publish
    assert 'api(token, "/git/ref/heads/main")' in publish
    assert '"/branches/main"' not in publish
    assert 'ref.get("ref") == "refs/heads/main"' in publish
    assert 'ref["object"].get("type") == "commit"' in publish
    assert 'ref["object"].get("sha") == sha' in publish


def test_reviewed_edge_contract_rejects_fictional_in_lock_relationship():
    target = TARGETS[1]
    genuine = _graph(target)
    validate_snapshot(genuine, ROOT, target, SHA)
    forged = deepcopy(genuine)
    resolved = forged["manifests"][f"deps/requirements-{target}.txt"]["resolved"]
    children = resolved["pkg:pypi/textual@8.2.8"]["dependencies"]
    children.remove("pkg:pypi/rich@15.0.0")
    children.append("pkg:pypi/shellingham@1.5.4")
    children.sort()
    assert sum(len(data["dependencies"]) for data in resolved.values()) == 14
    with pytest.raises(GraphRefused, match="Unreviewed exact wheel METADATA edge"):
        validate_snapshot(forged, ROOT, target, SHA)


@pytest.mark.parametrize("api_result,expected_success", [
    ("SUCCESS", True),
    ("ACCEPTED", False),  # e.g. older, superseded submission
    ("INVALID", False),
    ("", False),
    (None, False),
    ([], False),
    ({}, False),
])
def test_publisher_requires_explicit_success_not_accepted(
    monkeypatch, capsys, api_result, expected_success
):
    """HTTP 201 alone is insufficient to claim actual graph replacement."""
    graphs = [_graph(t) for t in TARGETS]
    for key, value in {
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "repocache-project/repocache", "GITHUB_SHA": SHA,
        "GITHUB_TOKEN": "test-token-never-log",
    }.items():
        monkeypatch.setenv(key, value)
    import scripts.ci_dependency_graph_submit_v05 as module
    actual_calls = []

    def mock_api(token, path, payload=None):
        assert token == "test-token-never-log"
        actual_calls.append((path, payload))
        if payload is None:
            assert path == "/repos/repocache-project/repocache/git/ref/heads/main"
            return _main_ref()
        return {"result": api_result}

    monkeypatch.setattr(module, "github_api", mock_api)
    if expected_success:
        submit(graphs, SHA)
        output = capsys.readouterr()
        assert "API reported SUCCESS" in output.out
        assert "graph readback NOT VERIFIED" in output.out
        assert not output.err
    else:
        with pytest.raises(GraphRefused, match="did not report SUCCESS"):
            submit(graphs, SHA)
        output = capsys.readouterr()
        assert "PASS:" not in output.out
        assert "test-token-never-log" not in (output.out + output.err)
    assert len(actual_calls) == 2
    assert actual_calls[0][1] is None
    assert actual_calls[1][0].endswith("/dependency-graph/snapshots")
    assert len(actual_calls[1][1]["manifests"]) == 3


def test_native_verification_is_triggered_by_every_graph_contract_change():
    """Both trigger families must cover the collector and publisher paths."""
    workflow = (
        ROOT / ".github/workflows/native-upstream-wheels.yml"
    ).read_text(encoding="utf-8")
    for path in (
        ".github/workflows/native-upstream-wheels.yml",
        ".github/workflows/dependency-graph-submit-v05.yml",
        "scripts/ci_native_upstream_wheels.py",
        "scripts/ci_dependency_graph_v05.py",
        "scripts/ci_dependency_graph_collect_v05.py",
        "scripts/ci_dependency_graph_submit_v05.py",
        "tests/test_dependency_graph_resolution_v05.py",
        "tests/test_dependency_graph_submission_v05.py",
        "pyproject.toml",
        "deps/build-wheels.lock",
        "deps/runtime-wheels.lock",
    ):
        assert workflow.count(f"      - '{path}'") == 2
    assert workflow.count("      - 'deps/requirements-*.txt'") == 2


def test_graph_pr_and_main_push_cover_graph_contract_tests():
    workflow = (
        ROOT / ".github/workflows/dependency-graph-submit-v05.yml"
    ).read_text(encoding="utf-8")
    events = workflow.split("\npermissions:", 1)[0]
    pr, push = events.split("  push:\n", 1)
    for path in (
        "tests/test_dependency_graph_resolution_v05.py",
        "tests/test_dependency_graph_submission_v05.py",
    ):
        assert f"      - '{path}'" in pr
        assert f"      - '{path}'" in push

@pytest.mark.parametrize("body,status,accepted", [
    (b'{"result":"SUCCESS"}', 201, True),
    (b'[]', 201, False),
    (b'null', 201, False),
    (b'"not-an-object"', 201, False),
    (b'123', 201, False),
    (b'{"result":', 201, False),
    (b'{"result":"SUCCESS"}', 202, False),
    (b'{"result":"SUCCESS"}' + b' ' * 20001, 201, False),
    (b'{"result":"SUCCESS","extension":NaN}', 201, False),
    (b'{"result":"SUCCESS","result":"SUCCESS"}', 201, False),
])
def test_github_api_transport_requires_correct_status_and_object(
    monkeypatch, body, status, accepted
):
    """Exercise the real HTTP wrapper without sending any network request."""
    import scripts.ci_dependency_graph_submit_v05 as module

    class Response:
        def __enter__(self):
            self.status = status
            return self

        def __exit__(self, *_args):
            return False

        def read(self, size):
            assert size == 20001
            return body[:size]

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == (
                "https://api.github.com/repos/repocache-project/repocache/dependency-graph/snapshots"
            )
            assert request.get_method() == "POST"
            assert timeout == 30
            return Response()

    monkeypatch.setattr(module.urllib.request, "build_opener",
                        lambda *args: Opener())
    path = "/repos/repocache-project/repocache/dependency-graph/snapshots"
    if accepted:
        assert module.github_api("dummy", path, {"version": 0}) == {
            "result": "SUCCESS"
        }
    else:
        with pytest.raises(GraphRefused):
            module.github_api("dummy", path, {"version": 0})


@pytest.mark.parametrize("error_kind", ["http", "transport"])
def test_github_api_transport_errors_never_echo_token(monkeypatch, error_kind):
    import scripts.ci_dependency_graph_submit_v05 as module

    class Opener:
        def open(self, request, timeout):
            if error_kind == "http":
                raise module.urllib.error.HTTPError(
                    request.full_url, 403, "test-token-never-log", {}, None
                )
            raise module.urllib.error.URLError("test-token-never-log")

    monkeypatch.setattr(module.urllib.request, "build_opener",
                        lambda *args: Opener())
    path = "/repos/repocache-project/repocache/dependency-graph/snapshots"
    with pytest.raises(GraphRefused) as error:
        module.github_api("test-token-never-log", path, {"version": 0})
    assert "test-token-never-log" not in str(error.value)


@pytest.mark.parametrize("invalid", [
    [], None, "malformed", {}, {"commit": {"sha": SHA}},
    {"ref": "refs/heads/main", "object": []},
    {"ref": "refs/heads/main", "object": {"sha": SHA}},
    {"ref": "refs/heads/main", "object": {"type": "tag", "sha": SHA}},
    {"ref": "refs/heads/other", "object": {"type": "commit", "sha": SHA}},
    {"object": {"type": "commit", "sha": SHA}},
    {"ref": "refs/heads/main", "object": {"type": "commit"}},
    _main_ref("0" * 40),
])
def test_mocked_ref_response_must_name_exact_main_commit(monkeypatch, invalid):
    graphs = [_graph(t) for t in TARGETS]
    for key, value in {
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "repocache-project/repocache", "GITHUB_SHA": SHA,
        "GITHUB_TOKEN": "dummy",
    }.items():
        monkeypatch.setenv(key, value)
    import scripts.ci_dependency_graph_submit_v05 as module
    calls = []

    def mock_api(token, path, payload=None):
        calls.append((path, payload))
        return invalid

    monkeypatch.setattr(module, "github_api", mock_api)
    with pytest.raises(GraphRefused, match="advanced"):
        submit(graphs, SHA)
    assert calls == [("/repos/repocache-project/repocache/git/ref/heads/main", None)]

def test_unfiltered_protected_main_dependency_gates_are_fail_closed():
    """Branch-required candidates are stable jobs in the unfiltered Tests run."""
    workflow = (ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8")
    header, jobs = workflow.split("\njobs:\n", 1)
    assert "  pull_request:" in header
    assert "    branches: [main, 'release/**', 'integration/**']" in header
    assert "    paths:" not in header
    assert "contents: write" not in workflow
    assert "--publish" not in workflow
    assert jobs.count("    if: ${{ always() }}") == 2

    def job(name):
        marker = f"  {name}:\n"
        assert jobs.count(marker) == 1
        tail = jobs.split(marker, 1)[1]
        return re.split(r"\n  (?=[a-z][a-z0-9-]+:\n)", tail, maxsplit=1)[0]

    native = job("dependency-native-validation")
    assert "uses: ./.github/workflows/native-upstream-wheels.yml" in native
    assert "contents: read" in native
    graph_source = job("dependency-graph-collect")
    assert "target: debian13-py313" in graph_source
    assert "target: almalinux10-py312" in graph_source
    assert "ci_dependency_graph_collect_v05.py" in graph_source
    assert "if-no-files-found: error" in graph_source

    for gate_name, prerequisite in (
        ("dependency-native-gate", "dependency-native-validation"),
        ("dependency-graph-gate", "dependency-graph-collect"),
    ):
        gate = job(gate_name)
        assert "if: ${{ always() }}" in gate
        assert f"needs: [{prerequisite}]" in gate
        assert "UPSTREAM_STATUS" in gate
        assert 'if [ "$UPSTREAM_STATUS" != \'success\' ]; then' in gate
        assert "exit 1" in gate
        assert "MAIN_TARGET" in gate
    preflight = job("dependency-graph-gate")
    assert "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in preflight
    assert "ci_dependency_graph_submit_v05.py" in preflight
    assert "--publish" not in preflight


def test_native_validation_is_reusable_without_write_tokens():
    native = (ROOT / ".github/workflows/native-upstream-wheels.yml").read_text(
        encoding="utf-8"
    )
    assert "\non:\n  workflow_call:\n" in native
    assert "contents: read" in native
    assert "contents: write" not in native
    assert "distro: [debian13, almalinux10]" in native
    assert "persist-credentials: false" in native


def _publisher_code() -> str:
    """Extract the exact privileged step's static Python without executing Actions."""
    import textwrap
    workflow = (ROOT / ".github/workflows/dependency-graph-submit-v05.yml").read_text()
    publisher = workflow.split("\n  publish:\n", 1)[1]
    text = publisher.split("          python3 - <<'PY'\n", 1)[1]
    text = text.split("\n          PY", 1)[0]
    return textwrap.dedent(text) + "\n"


def test_unprivileged_preflight_exports_complete_atomic_payload(monkeypatch, tmp_path, capsys):
    import base64
    import json
    import sys
    from scripts import ci_dependency_graph_submit_v05 as module

    graphs_dir = tmp_path / "graphs"
    graphs_dir.mkdir()
    for target in TARGETS:
        (graphs_dir / f"dependency-graph-preview-{target}.json").write_text(
            json.dumps(_graph(target))
        )
    output = tmp_path / "workflow-output"
    output.touch()
    monkeypatch.setattr(sys, "argv", ["preflight", "--source", str(ROOT),
                        "--directory", str(graphs_dir), "--sha", SHA,
                        "--github-output", str(output)])
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    module.main()
    key, value = output.read_text().strip().split("=", 1)
    assert key == "snapshot_b64"
    data = json.loads(base64.b64decode(value, validate=True))
    assert len(data["manifests"]) == 3
    assert data["sha"] == SHA
    assert data["job"]["correlator"] == "repocache-v05-wheelmeta-two-target"
    assert "NO API call" in capsys.readouterr().out


@pytest.mark.parametrize("situation", [
    "success", "accepted", "stale", "missing", "wrong-sha",
    "wrong-ref", "wrong-repo", "former-repo", "pr", "bad-json", "bad-base64",
    "bad-manifest", "bad-scope", "bad-edge", "forged-in-lock-edge",
    "forged-locked-version", "forged-build-version", "extra-manifest-field",
    "bad-scanned-type", "bad-scanned-format", "bool-version", "json-nan",
    "duplicate-json-key", "missing-token",
    "api-http-202", "api-bad-json", "api-nonobject", "api-oversized",
    "ref-wrong-name", "ref-missing-name", "ref-wrong-type",
    "ref-missing-type", "ref-malformed-object", "ref-missing-sha",
    "ref-legacy-branch", "ref-oversized", "ref-duplicate-key",
    "ref-malformed-json", "ref-nonobject", "ref-unexpected-status",
    "api-http-error", "api-transport-error", "api-redirect",
    "api-nan-response", "api-duplicate-response-key", "oversized-handoff",
    "impossible-calendar", "impossible-clock", "year-zero",
    "invalid-leap-day", "noncanonical-microseconds",
    "valid-leap-day", "valid-microseconds",
])
def test_actionless_write_job_refuses_bad_states(
    monkeypatch, situation, capsys
):
    import base64
    import json
    import urllib.request

    payload = combine_snapshots([_graph(t) for t in TARGETS])
    if situation == "wrong-sha":
        payload["sha"] = "0" * 40
    if situation == "bad-manifest":
        del payload["manifests"]["deps/requirements-build-v05.txt"]
    if situation in ("bad-scope", "bad-edge", "forged-in-lock-edge"):
        name = "deps/requirements-debian13-py313.txt"
        resolved = payload["manifests"][name]["resolved"]
        node = next(iter(resolved.values()))
        if situation == "bad-scope":
            node["scope"] = "development"
        elif situation == "bad-edge":
            for item in resolved.values():
                item["dependencies"] = []
        else:
            children = resolved["pkg:pypi/textual@8.2.8"]["dependencies"]
            children.remove("pkg:pypi/rich@15.0.0")
            children.append("pkg:pypi/shellingham@1.5.4")
            children.sort()
            assert sum(len(item["dependencies"]) for item in resolved.values()) == 14
    if situation in ("forged-locked-version", "forged-build-version"):
        manifest = ("deps/requirements-build-v05.txt"
                    if situation == "forged-build-version"
                    else "deps/requirements-debian13-py313.txt")
        resolved = payload["manifests"][manifest]["resolved"]
        old = ("pkg:pypi/setuptools@80.9.0" if situation == "forged-build-version"
               else "pkg:pypi/platformdirs@4.13.5")
        new = ("pkg:pypi/setuptools@99.99.99" if situation == "forged-build-version"
               else "pkg:pypi/platformdirs@99.99.99")
        record = resolved.pop(old)
        record["package_url"] = new
        resolved[new] = record
        for node in resolved.values():
            node["dependencies"] = sorted(
                new if child == old else child for child in node["dependencies"]
            )
    if situation == "extra-manifest-field":
        payload["manifests"]["deps/requirements-build-v05.txt"]["injected"] = "x"
    if situation == "bad-scanned-type":
        payload["scanned"] = 20261101
    elif situation == "bad-scanned-format":
        payload["scanned"] = "not-a-UTC-timestamp"
    elif situation == "bool-version":
        payload["version"] = False
    elif situation == "json-nan":
        payload["scanned"] = float("nan")
    elif situation in {
        "impossible-calendar", "impossible-clock", "year-zero",
        "invalid-leap-day", "noncanonical-microseconds",
        "valid-leap-day", "valid-microseconds",
    }:
        payload["scanned"] = {
            "impossible-calendar": "2026-02-30T12:00:00Z",
            "impossible-clock": "2026-99-99T99:99:99Z",
            "year-zero": "0000-01-01T00:00:00Z",
            "invalid-leap-day": "2025-02-29T00:00:00Z",
            "noncanonical-microseconds": "2026-11-01T00:00:00.000000Z",
            "valid-leap-day": "2024-02-29T12:34:56Z",
            "valid-microseconds": "2026-11-01T18:40:00.123456Z",
        }[situation]
    raw_payload = json.dumps(payload).encode()
    if situation == "duplicate-json-key":
        raw_payload = b'{"version": 0,' + raw_payload[1:]
    encoded = base64.b64encode(raw_payload).decode()
    if situation == "oversized-handoff":
        # This is valid JSON, and base64 is under its separate 70K limit.
        raw_payload += b" " * (50000 - len(raw_payload))
        assert len(raw_payload) == 50000
        encoded = base64.b64encode(raw_payload).decode()
        assert len(encoded) < 70000
    if situation == "missing":
        encoded = ""
    elif situation == "bad-json":
        encoded = base64.b64encode(b"{").decode()
    elif situation == "bad-base64":
        encoded = "!not-valid!"
    monkeypatch.setenv("SNAPSHOT_B64", encoded)
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request" if situation == "pr" else "push")
    monkeypatch.setenv("GITHUB_REF", "refs/pull/206/merge" if situation == "wrong-ref"
                      else "refs/heads/main")
    monkeypatch.setenv("GITHUB_REPOSITORY", "another/repo" if situation == "wrong-repo"
                      else "teixemf/repocache" if situation == "former-repo"
                      else "repocache-project/repocache")
    if situation == "missing-token":
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GITHUB_TOKEN", "mock-token-never-log")

    calls = []
    class Response:
        def __init__(self, status, body):
            self.status = status
            self.body = body
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return False
        def read(self, n):
            assert n == 20001
            return self.body
    class Opener:
        def __init__(self, handlers):
            assert any(
                isinstance(h, urllib.request.ProxyHandler) and not h.proxies
                for h in handlers
            )
            self.handlers = handlers

        def open(self, request, timeout):
            calls.append((request.full_url, request.get_method(), request.data))
            assert timeout == 30
            if situation == "api-transport-error":
                raise urllib.error.URLError("mock-token-never-log")
            if situation == "api-http-error":
                raise urllib.error.HTTPError(
                    request.full_url, 403, "mock-token-never-log", {}, None,
                )
            if situation == "api-redirect":
                redirect = next(
                    h for h in self.handlers if h.__class__.__name__ == "NoRedirect"
                )
                redirect.redirect_request(
                    request, None, 302, "redirect", {},
                    "https://attacker.invalid/token",
                )
                raise AssertionError("Redirect must be refused")
            if request.data is None:
                assert request.get_method() == "GET"
                # A verbose branch response after a large signed squash exceeds
                # the retained bound; only the compact exact-ref GET may pass.
                if request.full_url.endswith("/branches/main"):
                    verbose = {"commit": {"sha": SHA, "message": "x" * 65534}}
                    return Response(200, json.dumps(verbose).encode()[:20001])
                assert request.full_url == (
                    "https://api.github.com/repos/repocache-project/repocache/git/ref/heads/main"
                )
                ref = _main_ref("0" * 40 if situation == "stale" else SHA)
                if situation == "ref-wrong-name":
                    ref["ref"] = "refs/heads/other"
                elif situation == "ref-missing-name":
                    del ref["ref"]
                elif situation == "ref-wrong-type":
                    ref["object"]["type"] = "tag"
                elif situation == "ref-missing-type":
                    del ref["object"]["type"]
                elif situation == "ref-malformed-object":
                    ref["object"] = []
                elif situation == "ref-missing-sha":
                    del ref["object"]["sha"]
                elif situation == "ref-legacy-branch":
                    ref = {"commit": {"sha": SHA}}
                raw_ref = json.dumps(ref).encode()
                if situation == "ref-oversized":
                    raw_ref += b" " * (20001 - len(raw_ref))
                elif situation == "ref-duplicate-key":
                    raw_ref = b'{"ref":"refs/heads/other",' + raw_ref[1:]
                elif situation == "ref-malformed-json":
                    raw_ref = b'{"ref":'
                elif situation == "ref-nonobject":
                    raw_ref = b'[]'
                return Response(202 if situation == "ref-unexpected-status" else 200, raw_ref)
            assert request.full_url == (
                "https://api.github.com/repos/repocache-project/repocache/dependency-graph/snapshots"
            )
            assert request.get_method() == "POST"
            if situation == "api-http-202":
                return Response(202, b'{"result":"SUCCESS"}')
            if situation == "api-bad-json":
                return Response(201, b'{"result":')
            if situation == "api-nonobject":
                return Response(201, b'[]')
            if situation == "api-oversized":
                valid = b'{"result":"SUCCESS"}'
                return Response(201, valid + b" " * (20001 - len(valid)))
            if situation == "api-nan-response":
                return Response(201, b'{"result":"SUCCESS","extension":NaN}')
            if situation == "api-duplicate-response-key":
                return Response(201, b'{"result":"SUCCESS","result":"SUCCESS"}')
            response = "ACCEPTED" if situation == "accepted" else "SUCCESS"
            return Response(201, json.dumps({"result": response}).encode())
    monkeypatch.setattr(
        urllib.request, "build_opener", lambda *handlers: Opener(handlers)
    )

    if situation in ("success", "valid-leap-day", "valid-microseconds"):
        exec(compile(_publisher_code(), "actionless-publisher", "exec"), {})
        output = capsys.readouterr()
        assert "API reported SUCCESS" in output.out
        assert len(calls) == 2
        assert len(json.loads(calls[1][2])["manifests"]) == 3
    else:
        with pytest.raises(SystemExit, match="FAIL: dependency graph submission boundary"):
            exec(compile(_publisher_code(), "actionless-publisher", "exec"), {})
        output = capsys.readouterr()
        assert "mock-token-never-log" not in output.out + output.err
        assert "PASS:" not in output.out
        if situation.startswith("ref-"):
            assert len(calls) == 1 and calls[0][1:] == ("GET", None)
        elif situation in ("stale", "accepted", "api-http-202",
                         "api-bad-json", "api-nonobject", "api-oversized",
                         "api-nan-response", "api-duplicate-response-key"):
            assert len(calls) == (1 if situation == "stale" else 2)
        elif situation in ("api-http-error", "api-transport-error", "api-redirect"):
            assert len(calls) == 1
        else:
            assert not calls


def test_actionless_publisher_inline_python_compiles():
    compile(_publisher_code(), "actionless-publisher", "exec")


@pytest.mark.parametrize("attack", [
    "duplicate-version-key", "nan-scanned", "bool-version",
    "impossible-calendar", "impossible-clock", "year-zero",
    "invalid-leap-day", "noncanonical-microseconds",
])
def test_preflight_refuses_noncanonical_source_artifact(tmp_path, attack):
    """The read-only preflight must not collapse forged artifact JSON fields."""
    import json
    directory = tmp_path / "graphs"
    directory.mkdir()
    for target in TARGETS:
        snapshot = _graph(target)
        if attack == "bool-version" and target == TARGETS[0]:
            snapshot["version"] = False
        raw = json.dumps(snapshot)
        if target == TARGETS[0] and attack == "duplicate-version-key":
            raw = '{"version": 0,' + raw[1:]
        if target == TARGETS[0] and attack == "nan-scanned":
            snapshot["scanned"] = float("nan")
            raw = json.dumps(snapshot)
        if target == TARGETS[0] and attack in {
            "impossible-calendar", "impossible-clock", "year-zero",
            "invalid-leap-day", "noncanonical-microseconds",
        }:
            snapshot["scanned"] = {
                "impossible-calendar": "2026-02-30T12:00:00Z",
                "impossible-clock": "2026-99-99T99:99:99Z",
                "year-zero": "0000-01-01T00:00:00Z",
                "invalid-leap-day": "2025-02-29T00:00:00Z",
                "noncanonical-microseconds": "2026-11-01T00:00:00.000000Z",
            }[attack]
            raw = json.dumps(snapshot)
        (directory / f"dependency-graph-preview-{target}.json").write_text(raw)
    with pytest.raises(GraphRefused):
        read_snapshots(ROOT, directory, SHA)


@pytest.mark.parametrize("timestamp", [
    "2024-02-29T12:34:56Z",
    "2026-11-01T18:40:00.123456Z",
    "2026-11-01T18:40:00Z",
])
def test_canonical_actual_calendar_timestamps_are_accepted(timestamp):
    """Both source profiles accept valid ISO timestamps from the producer."""
    for target in TARGETS:
        snap = _graph(target)
        snap["scanned"] = timestamp
        assert validate_snapshot(snap, ROOT, target, SHA)["scanned"] == timestamp


def test_inline_http_and_handoff_negative_fixtures_are_mutation_sensitive(
    monkeypatch, capsys,
):
    """Remove one protection at a time in an isolated mock-only publisher.

    The valid-JSON adversarial fixture would falsely publish on that mutation.
    This test never uses a real API token or outbound GitHub API call.
    """
    import base64
    import json
    import urllib.request

    payload = combine_snapshots([_graph(target) for target in TARGETS])
    raw = json.dumps(payload, separators=(",", ":")).encode()
    code = _publisher_code()
    success_json = b'{"result":"SUCCESS"}'
    mutations = (
        (
            "api-response-size",
            raw,
            success_json + b" " * (20001 - len(success_json)),
            'require(len(body) <= 20000, "Oversized API response")',
        ),
        (
            "raw-handoff-size",
            raw + b" " * (50000 - len(raw)),
            success_json,
            'require(0 < len(raw) < 50000, "Invalid snapshot handoff length")',
        ),
        (
            "api-json-constant",
            raw,
            b'{"result":"SUCCESS","extension":NaN}',
            "parse_constant=reject_json_constant",
        ),
    )
    for name, handoff, answer, removed in mutations:
        assert len(handoff) <= 50000
        if name == "raw-handoff-size":
            assert len(handoff) == 50000
            assert len(base64.b64encode(handoff)) < 70000
        assert code.count(removed) == (2 if name == "api-json-constant" else 1)
        # First occurrence of parse_constant is the API response parser.
        weakened = code.replace(removed, "", 1)
        monkeypatch.setenv("SNAPSHOT_B64", base64.b64encode(handoff).decode())
        monkeypatch.setenv("GITHUB_TOKEN", "synthetic-token-never-log")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
        monkeypatch.setenv("GITHUB_REPOSITORY", "repocache-project/repocache")
        monkeypatch.setenv("GITHUB_SHA", SHA)
        calls = []

        class Response:
            def __init__(self, status, body):
                self.status = status
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, limit):
                return self.body[:limit]

        class Opener:
            def open(self, request, timeout):
                calls.append(request.get_method())
                if request.data is None:
                    return Response(200, json.dumps(_main_ref()).encode())
                return Response(201, answer)

        monkeypatch.setattr(urllib.request, "build_opener", lambda *args: Opener())
        with pytest.raises(SystemExit, match="FAIL: dependency graph submission boundary"):
            exec(compile(code, f"protected-{name}", "exec"), {})
        assert "PASS:" not in capsys.readouterr().out
        if name == "api-json-constant":
            assert weakened.count("parse_constant=reject_json_constant") == 1
        # The otherwise valid inputs pass with the one safeguard removed.
        exec(compile(weakened, f"mutant-{name}", "exec"), {})
        observed = capsys.readouterr()
        assert "API reported SUCCESS" in observed.out
        assert "synthetic-token-never-log" not in observed.out + observed.err
        assert calls[-2:] == ["GET", "POST"]
