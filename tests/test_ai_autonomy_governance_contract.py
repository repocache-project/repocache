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


def test_new_development_uses_current_main_at_operational_entrypoints():
    for path in (
        "AGENTS.md", "CONTRIBUTING.md", "docs/DEVELOPMENT_WORKFLOW.md",
        "docs/DEVELOPMENT_FAST_PATH.md", "docs/RELEASE_LIFECYCLE.md",
        ".github/pull_request_template.md",
    ):
        text = read(path)
        assert any("short-lived" in line and line.count("`main`") >= 2
                   for line in text.splitlines()), path
        assert "Send feature PRs to this lane" not in text, path
        assert "route normal feature work for every selected" not in text, path


def test_each_escalation_and_control_keeps_its_substance():
    policy = read("docs/PR_REVIEW_GOVERNANCE.md")
    criteria = {
        "ESC": (
            "approved requirement", "significant architectural change",
            "reduction of protection", "mandatory controls would change",
            "external dependency has material impact", "difficult to reverse",
            "acceptance criteria cannot be met", "uncertainty has material consequences",
            "maintenance burden would materially increase", "operational acceptance",
        ),
        "CTL": (
            "functional and technical scope", "resolve mandatory escalations",
            "trusted producers", "implementation and its consequences",
            "never weaken", "live exact head/base", "issue, milestone and pr",
            "resulting protected commit/tree", "pass / fail / not verified",
            "no unauthorized direct or force push",
        ),
    }
    for prefix, obligations in criteria.items():
        for number, obligation in enumerate(obligations, 1):
            row, = (line for line in policy.splitlines()
                    if line.startswith(f"| {prefix}-{number:03d} |"))
            assert obligation in row.lower(), row


def test_policy_adoption_and_release_cannot_grant_standing_authority():
    policy = read("docs/PR_REVIEW_GOVERNANCE.md")
    for condition in (
        "P4 policy adoption grants no standing authority",
        "Only after T5/P5 validation and explicit owner activation",
        "every applicable CTL, no unresolved ESC",
        "A mandatory boundary that cannot be demonstrated blocks",
        "Prior gate acceptance does not carry into P5",
        "owner explicitly reinstates a validated boundary",
    ):
        assert condition in policy
    release = read("docs/RELEASE_LIFECYCLE.md")
    for boundary in ("OQ-007", "FR-018", "SR-011", "#25436613",
                     "Publication is **NO-GO**", "its eight assets",
                     "refusal of unsigned or tampered sources"):
        assert boundary in release
