"""Guard adopted AI autonomy without relaxing protected acceptance.

These tests check repository guidance, not live GitHub permissions or CI results.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def test_autonomy_is_not_an_intermediate_approval_gate():
    guide = read("AGENTS.md")
    workflow = read("docs/DEVELOPMENT_WORKFLOW.md")
    for token in ("Autonomous execution by default", "independent approved work"):
        assert token.lower() in (guide + workflow).lower()
    assert "A completed plan, test, PR, CI run or checkpoint is not itself a stopping condition" in guide
    assert "all original applicable criteria PASS" in workflow
    assert "NOT VERIFIED" in workflow


def test_transition_suspends_delegation_and_preserves_protected_boundaries():
    policy = read("docs/PR_REVIEW_GOVERNANCE.md")
    documents = (
        read("AGENTS.md"), read("CONTRIBUTING.md"),
        read("docs/DEVELOPMENT_WORKFLOW.md"),
        read("docs/DEVELOPMENT_FAST_PATH.md"),
        read(".github/pull_request_template.md"),
        read("docs/PR_MILESTONE_GOVERNANCE.md"),
    )
    for document in documents:
        assert "PR #245" in document
        assert "harmonization" in document
        assert "suspended" in document
        assert "integration/vMAJOR.MINOR.PATCH" in document or "versioned-integration" in document
        assert "separate explicit owner authorization" in document
        assert "PR_REVIEW_GOVERNANCE.md#transitional-governance" in document

    assert "all nine strict required" in policy
    assert "every original applicable acceptance criterion PASS" in policy
    assert "main" in policy and "release/*" in policy
    assert "distinct explicit maintainer permission" in policy
    assert "all previous standing integration merge delegation is suspended" in policy
    assert "Every protected merge during this period requires separate explicit, authenticated owner authorization" in policy
    assert "exact PR, full HEAD and base SHAs, effective diff and merge operation" in policy
    assert "No governance PR can authorize its own protected merge" in policy
    assert "only after the target controls are validated at T5/P5" in policy
    assert "the owner explicitly accepts and activates that authority" in policy
    assert "A3 permits an expressly scoped draft PR" in policy
    assert "A4 / T3 / P3" in policy
    for prefix in ("ESC", "CTL"):
        for number in range(1, 11):
            assert f"| {prefix}-{number:03d} |" in policy

    template = read(".github/pull_request_template.md")
    assert "Primary issue: #478" in template
    assert "milestone #5 — Governance Transition" in template
    assert "non-closing issue reference" in template


def test_live_queue_configuration_is_not_implicit_pilot_authorization():
    queue = read("docs/INTEGRATION_MERGE_QUEUE_PROPOSAL.md")
    assert "ruleset #26753319" in queue
    assert "active" in queue and "NOT VERIFIED" in queue
    assert "separately authorized" in queue
    assert "maintainer-controlled action" not in queue
    lifecycle = read("docs/RELEASE_LIFECYCLE.md")
    assert "historical migration" in lifecycle
    assert "## Before allowing parallel AI sessions to resume" not in lifecycle
