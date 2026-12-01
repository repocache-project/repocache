## Change

Primary issue: #N
Objective milestone / target branch (normally `main` from a short-lived branch based on current `main`):
**What changed and why?** (2–4 sentences)
Substantive AI assistance, if any:

## Evidence

- Exact PR HEAD / target base:
- Relevant acceptance criteria: PASS / FAIL / NOT VERIFIED, with CI/test links (link the existing issue checklist; list only changed or exceptional results):
- Tests executed beyond required CI, or tests not executed:
- Native VM / signed-candidate / broader parent-issue criteria still open (if applicable):

## Risk and recovery

- Risk: low (docs/test), normal (feature/fix), or high (privileged install, TLS, APT/DNF, signing, recovery, trust boundary).
- Security/compatibility effect; negative tests if relevant:
- Rollback / refusal / recovery behaviour if applicable:

## Integration

- Required checks and blocking threads: inspect on the **exact** HEAD/base immediately before merge.
- Authority: the PR #245 versioned-integration delegation and its harmonization are suspended during the transition. Record separate explicit owner authorization for the exact transition PR, HEAD, base, effective diff and merge operation, or state that it is outstanding. Preserve specific owner holds and separate publication authority. Record the live queue requirement, permitted merge method and post-merge verification.
- Transition tracking: use `Primary issue: #478` and milestone #5 — Governance Transition for transition PRs. Use a non-closing issue reference.
- Link: [transitional governance](../docs/PR_REVIEW_GOVERNANCE.md#transitional-governance).
- Link: [staged acceptance](../docs/ACCEPTANCE_STAGES.md) and [default fast path](../docs/DEVELOPMENT_FAST_PATH.md).

The issue checklist is the full acceptance ledger. Do not paste duplicated CI logs or omit a required criterion. A green CI run does not establish native-host, signing or release acceptance.
