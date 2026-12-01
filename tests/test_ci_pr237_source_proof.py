"""Real disposable Git histories for the PR237 reconciled-source boundary."""
from pathlib import Path
import subprocess

import pytest

from scripts import ci_pr237_source_proof as proof


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def put(repo, path, text):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.email", "fixture@example.invalid")
    git(repo, "config", "user.name", "Disposable fixture")
    changed = proof.GOVERNANCE | proof.LATER_TECHNICAL | proof.IDENTITY
    for path in changed:
        put(repo, path, "before")
    common = commit(repo, "common")
    git(repo, "switch", "-c", "integration")
    for path in changed:
        put(repo, path, "historical")
    pin = commit(repo, "historical #249")
    for path in proof.LATER_TECHNICAL:
        put(repo, path, "approved later technical")
    for path in proof.WORKER:
        put(repo, path, "approved worker")
    integration = commit(repo, "approved integration")
    git(repo, "update-ref", "refs/remotes/origin/integration/v0.6.0", integration)
    git(repo, "switch", "main")
    for path in changed | proof.WORKER:
        put(repo, path, git(repo, "show", f"{integration}:{path}"))
    for path in proof.GOVERNANCE:
        put(repo, path, "approved governance")
    baseline = commit(repo, "reconciled squash")
    monkeypatch.setattr(proof, "PR249", pin)
    monkeypatch.setattr(proof, "INTEGRATION", integration)
    monkeypatch.setattr(proof, "RECONCILED", baseline)
    return repo, common, baseline


def test_reconciled_exact_head_without_historical_ancestry(history):
    repo, _, baseline = history
    assert not proof.ancestor(repo, proof.PR249, baseline)
    put(repo, "unrelated.txt", "candidate change")
    head = commit(repo, "candidate")
    evidence = proof.prove(repo, head)
    assert evidence["mode"] == "reconciled-exact-head"
    assert evidence["head"] == head
    assert set(evidence["identity_exact"]) == proof.IDENTITY
    assert set(evidence["governance_differences"]) == proof.GOVERNANCE
    assert set(evidence["later_technical_changes"]) == proof.LATER_TECHNICAL


def test_legacy_route_remains_available(history):
    repo, common, _ = history
    git(repo, "checkout", "--detach", common)
    assert proof.prove(repo, common)["mode"] == "legacy-merge"


@pytest.mark.parametrize("damage", ["missing", "symlink", "mode", "identity"])
def test_reconciled_candidate_refuses_missing_or_unreviewed_prerequisite(history, damage):
    repo, _, _ = history
    if damage == "identity":
        path = sorted(proof.IDENTITY)[0]
        put(repo, path, "unreviewed identity")
    else:
        path = repo / sorted(proof.WORKER)[0]
        if damage == "mode":
            path.chmod(0o755)
        else:
            path.unlink()
            if damage == "symlink":
                path.symlink_to("elsewhere")
    head = commit(repo, damage)
    with pytest.raises(proof.Refused):
        proof.prove(repo, head)


def test_refuses_unexpected_baseline_content_mapping(history, monkeypatch):
    repo, _, _ = history
    put(repo, sorted(proof.IDENTITY)[0], "wrong baseline")
    baseline = commit(repo, "wrong mapping")
    monkeypatch.setattr(proof, "RECONCILED", baseline)
    with pytest.raises(proof.Refused, match="content mapping"):
        proof.prove(repo, baseline)


def test_refuses_unverified_integration_ref(history):
    repo, common, baseline = history
    git(repo, "update-ref", "refs/remotes/origin/integration/v0.6.0", common)
    with pytest.raises(proof.Refused, match="ancestry"):
        proof.prove(repo, baseline)


def test_refuses_wrong_checked_out_head(history):
    repo, common, _ = history
    with pytest.raises(proof.Refused, match="HEAD mismatch"):
        proof.prove(repo, common)


def test_booted_harness_uses_proved_source_before_guest_placement():
    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts/ci_pr237_booted_vm.sh").read_text()
    subprocess.run(["bash", "-n", str(root / "scripts/ci_pr237_booted_vm.sh")], check=True)
    function = script.split("prepare_pinned_synthetic_source() {", 1)[1].split("\n}\n", 1)[0]
    direct, legacy = function.split("legacy-merge)", 1)
    assert "ci_pr237_source_proof.py" in direct
    assert 'combined_sha="$sha"' in direct
    assert 'git archive "$combined_sha"' in direct
    assert "git worktree add" not in direct and " merge --no-ff" not in direct
    assert 'merge --no-ff --no-edit "$PR249_INTEGRATION_SHA"' in legacy
    assert "return 1" in legacy
    assert "synthetic-source-content-proof.json" in function
    assert "synthetic-source-provenance.txt" in function
