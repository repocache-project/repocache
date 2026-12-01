#!/usr/bin/env python3
"""Read-only proof of the #249 prerequisites on the #480 reconciled baseline."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

PR249 = "69b13b8882560b29515ec2405463b70e40c8aa44"
INTEGRATION = "c52616c195cc3e784324ff44655429f5647d7f79"
RECONCILED = "b643f9a9f5d0b40f087d4a8ce99781c839c57bee"
GOVERNANCE = {
    "docs/RELEASE_ACCEPTANCE_POLICY.md",
    "docs/RELEASE_TARGET_V0.6.0.md",
    "docs/TESTING.md",
    "tests/test_release_lifecycle_contract.py",
}
LATER_TECHNICAL = {
    "src/repocache/upgrade.py",
    "tests/test_cli_update_install.py",
}
IDENTITY = {
    "src/repocache/signatures.py",
    "src/repocache/releases.py",
    "scripts/release_provenance.py",
    "scripts/verify_release_candidate.py",
}
WORKER = {
    "scripts/build_release.py",
    "scripts/build_native_root_worker.py",
    "scripts/install_native_root_worker.py",
    "scripts/stage_native_root_worker.py",
    "tests/test_v06_release_source_inventory.py",
    "src/repocache/server_root_control_host_preflight_v1.py",
    "release-policy.json",
}


class Refused(ValueError):
    pass


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], text=True, encoding="utf-8"
    )


def ancestor(repo: Path, older: str, newer: str) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", older, newer],
        check=False,
    )
    if result.returncode not in (0, 1):
        raise Refused("Could not verify Git ancestry")
    return result.returncode == 0


def entries(repo: Path, commit: str, paths: set[str]) -> dict[str, list[str]]:
    records = git(repo, "ls-tree", "-r", "-z", commit, "--", *sorted(paths))
    result = {}
    for record in records.split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        mode, kind, blob = meta.split()
        if path not in paths or mode not in ("100644", "100755") or kind != "blob":
            raise Refused(f"Non-regular or unexpected prerequisite: {path}")
        result[path] = [mode, blob]
    if set(result) != paths:
        raise Refused("Missing prerequisite paths: " + ", ".join(sorted(paths - set(result))))
    return result


def prove(repo: Path, head: str) -> dict:
    if git(repo, "rev-parse", "--is-shallow-repository").strip() != "false":
        raise Refused("Full Git history required")
    for commit in (head, PR249, INTEGRATION, RECONCILED):
        if not re.fullmatch(r"[0-9a-f]{40}", commit) or git(
            repo, "rev-parse", "--verify", commit + "^{commit}"
        ).strip() != commit:
            raise Refused("Exact Git commit required")
    if git(repo, "rev-parse", "HEAD").strip() != head:
        raise Refused("Checked-out HEAD mismatch")
    if not ancestor(repo, PR249, INTEGRATION) or not ancestor(
        repo, INTEGRATION, "refs/remotes/origin/integration/v0.6.0"
    ):
        raise Refused("Approved #249/integration ancestry not verified")
    evidence = {
        "head": head, "pr249": PR249, "approved_integration": INTEGRATION,
        "reconciled_baseline": RECONCILED,
    }
    if not ancestor(repo, RECONCILED, head):
        # Preserve the existing legacy fixture merge, never fall back from a
        # failed proof for a reconciled descendant.
        return {**evidence, "mode": "legacy-merge"}

    changed = set(filter(None, git(
        repo, "diff", "--name-only", "--no-renames", "-z",
        PR249 + "^", PR249, "--"
    ).split("\0")))
    if not (GOVERNANCE | LATER_TECHNICAL | IDENTITY) <= changed:
        raise Refused("Historical #249 path inventory mismatch")
    historical = entries(repo, PR249, changed)
    approved = entries(repo, INTEGRATION, changed | WORKER)
    baseline = entries(repo, RECONCILED, changed | WORKER)
    if {p for p in changed if approved[p] != baseline[p]} != GOVERNANCE:
        raise Refused("Unexpected integration/reconciled content mapping")
    technical = changed - GOVERNANCE
    if {p for p in technical if historical[p] != approved[p]} != LATER_TECHNICAL:
        raise Refused("Unexpected historical technical content mapping")
    if any(approved[p] != baseline[p] for p in WORKER):
        raise Refused("Worker prerequisite baseline content mismatch")
    current = entries(repo, head, technical | WORKER)
    if any(current[p][0] != baseline[p][0] for p in current):
        raise Refused("Candidate prerequisite mode changed")
    if any(current[p] != historical[p] for p in IDENTITY):
        raise Refused("Historical identity verifier changed; reviewed proof required")
    return {
        **evidence, "mode": "reconciled-exact-head",
        "historical_paths": sorted(changed),
        "governance_differences": sorted(GOVERNANCE),
        "later_technical_changes": sorted(LATER_TECHNICAL),
        "historical_entries": historical,
        "approved_entries": approved,
        "baseline_entries": baseline,
        "candidate_entries": current,
        "identity_exact": sorted(IDENTITY),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    try:
        evidence = prove(Path.cwd(), args.head)
        args.evidence.write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Synthetic source proof refused: {exc}", file=sys.stderr)
        return 1
    print(evidence["mode"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
