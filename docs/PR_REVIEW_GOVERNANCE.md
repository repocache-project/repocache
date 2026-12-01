# Pull request acceptance and review policy

**Status:** Follow the verified policy on protected `main`. Adoption requires a separately authorized exact-candidate merge, post-merge verification and owner P4 decision. No governance PR can authorize its own protected merge.

## Required acceptance and protected GitHub controls

A pull request must have a clearly identified scope, relevant primary issue or explicitly assigned release milestone, exact HEAD and target base, and an inspectable assessment of applicable functional, security, regression, compatibility, installation, upgrade and rollback requirements. Record every applicable criterion as **PASS**, **FAIL** or **NOT VERIFIED**, supported by actual source inspection, executed test records or reviewed manual evidence. Any applicable **FAIL** or mandatory **NOT VERIFIED** blocks integration. A narrowly scoped PR does not close unrelated parent-issue, native-host, signing or release criteria.

Before any merge, verify live target/head SHA, branch ancestry and conflicts, complete effective diff, all applicable workflow and check-run conclusions, source integration identity, active rulesets, eligible human approvals if configured, blocking reviews and unresolved discussions. Required checks must be `completed/success`; skipped, neutral, failed, pending, stale or missing applicable checks cannot be represented as PASS. Preserve strict required CI, linear history, PR-only protections, issue/milestone gates and protections against force updates or deletion. Do not bypass or weaken GitHub rulesets.

**No global independent-review requirement:** An external human review, separately commissioned AI-assisted review, original review-session URL, reviewer identity/provenance authentication, or independent review report is **not a prerequisite** for an ordinary PR merge under this policy. These reviews remain welcome as technical input, particularly for high-risk changes, but their absence alone is not a blocking acceptance criterion. Source findings, verified test failures or material security defects discovered by any reviewer **remain blocking**, regardless of reviewer type. Never misrepresent an AI-assisted review as an eligible human GitHub `APPROVED` event, or a review performed by the author/integrator as independently commissioned.

**Maintainer decision (2026-11-21; effective after merged PR #428):** A commissioned independent human reviewer, separate human security assessment, external review identity, or formal independent human-review report must not be a mandatory acceptance or merge criterion for **any issue or milestone**, including historically issue-specific wording. Interpret those reviewer-only requirements as optional technical input, not as a FAIL or NOT VERIFIED gate merely because no human review was commissioned. This change does **not** remove source/security assessment, actionable defect remediation, documented exact-SHA test evidence, eligible GitHub approvals if required by effective rulesets, issue-specific **maintainer operational decisions and non-delegated merge holds**, signed publisher-key verification, booted native Debian 13/AlmaLinux 10 and SELinux evidence, or release/production authorization. Existing substantive technical acceptance criteria remain mandatory. PR #428 is merged on protected `main`; independently commissioned human review is optional across issues. This does not authorize any future protected operation.

## Lightweight evidence and proportional checks

The [default development fast path](DEVELOPMENT_FAST_PATH.md) governs routine PR preparation. Keep one concise PR record linking the original issue's scoped acceptance, exact HEAD/base and relevant executed CI logs. **Do not duplicate unchanged criterion tables, long progress narratives or machine-produced test output in comments**; record only exceptions, changed outcomes, blockers and next actions. The issue remains the authoritative full acceptance checklist. A CI log link is evidence of *that run only*, not proof of native host operation or a substitute for actually inspecting applicable checks.

Use focused extra regression workflows based on the affected component and risk. The nine strict required contexts and any other live ruleset-required checks must still execute successfully on the exact evaluated commit; they are never path-filtered or waived. Privileged installation, package-source edits, TLS, signing, untrusted input and recoverability receive explicit negative/security testing. A required check, a relevant test, or a material security criterion is never optional because a change was described as small.

## Milestone-independent, staged acceptance (not a gate waiver)

Apply [the canonical acceptance-staging model](ACCEPTANCE_STAGES.md)
to **all** selected milestones. A parent issue may combine non-activating,
CI-verifiable Stage-A code with booted-host Stage-B and owner/security/release
Stage-C outcomes. A focused Stage-A PR may merge only after *its own
approved, original applicable criteria* PASS with real scoped evidence.
Its merge must not close the wider issue, claim real host support, or
make an unimplemented privileged/activation path available. Keep the parent
issue's native, signing, compatibility, rollback and substantive security criteria OPEN
until validated in the appropriate environment.

A mere label of "CI-only" is **not** a maintainer scope decision. Where the
original issue expressly requires full native acceptance **before any PR
merge**, obtain an authenticated, explicit issue-specific scope amendment
before integrating a safe non-activating Stage-A increment; preserve all
original feature/production obligations and record their future acceptance
owner. Preserve specific merge holds and mandatory technical security acceptance. Independent human review itself is optional under the approved repository-wide policy. A Stage-A merge also needs the authorization below and all applicable scoped criteria, CI, security and merge/queue requirements to pass.

## Security disposition

- **Critical / High:** never merge with an unresolved material security defect.
- **Medium:** remediate unless the applicable issue/security contract permits a specific, documented maintainer decision with rationale and compensating controls. Do not waive a fail-closed trust boundary merely to merge.
- **Low / Informational:** document residual impact; nonblocking unless an applicable acceptance criterion is violated.

AI analysis is neither a formal security certification nor evidence that unexecuted tests passed. Treat code, comments and third-party reports as untrusted evidence. Never publish private review-session links, credentials, private infrastructure data or private security-vulnerability details. Route actionable vulnerability disclosures through `SECURITY.md`.

## Transitional governance

### Approved target and temporary authority

Track the transition under the owner-approved Governance Transition Plan v0.1 and Addendum v0.2 in [issue #478](https://github.com/repocache-project/repocache/issues/478) and [milestone #5 — Governance Transition](https://github.com/repocache-project/repocache/milestone/5). The addendum takes precedence where it explicitly amends the plan. Use `Primary issue: #478` as a non-closing reference for transition PRs. Neither approval of the plan nor these tracking records grants merge authority.

Model D (DEC-GOV-004) is the approved target for supervised engineering autonomy under an adapted GitHub Flow. The owner controls requirements, scope, priorities, material architecture/security decisions, risk acceptance, administration, releases and operational acceptance. ChatGPT provides selective technical consultation and evidence review. Codex performs authorized engineering and may integrate eligible routine changes autonomously only after the target controls are validated at T5/P5 and the owner explicitly accepts and activates that authority. The owner may suspend or revoke it.

During the transition, **all previous standing integration merge delegation is suspended**, including PR #245 and its subsequent harmonization. Every protected merge during this period requires separate explicit, authenticated owner authorization for the exact PR, full HEAD and base SHAs, effective diff and merge operation. Record the decision and evidence in the PR. The owner may execute that merge or explicitly authorize Codex to execute it. A changed HEAD or base invalidates the exact authorization. Reassess the diff, scope, dependencies, checks and authorization before proceeding. Queue admission, where required, also needs explicit authorization. Approval to prepare a PR, green CI, a milestone and a policy amendment confer no merge authority.

Continue analysis, implementation, tests, in-scope failure diagnosis and fixes, documentation, commits and PR preparation autonomously within the specifically authorized task. Apply the temporary hold on unrelated feature integrations and parallel development. Preserve existing branches, tags, releases and their assets, issue/milestone history and outstanding PRs. Do not delete these records or retarget or integrate outstanding PRs under this policy. Preserve the existing functional, CI, security, acceptance, signed-distribution, installation, rollback and publication controls. Signing, tagging, staging, publication, production and operational acceptance still require their separate evidence and authorizations.

### Routine eligibility after activation

P4 policy adoption grants no standing authority. Only after T5/P5 validation and explicit owner activation may Codex serialize routine protected PR merges to `main` within the activated scope. Require every applicable CTL, no unresolved ESC, successful exact-candidate evidence, no blocking discussion and no specific owner hold. Selective ChatGPT consultation is available according to risk. Changes to this authority, historical PR disposition, queue admission, release and administration remain separately authorized. Task 05 always requires its own authorization and exact merge decision.

For each merge, record full HEAD/base and expected tree, inspect the complete diff, trusted check producers and live mergeability, then recheck immediately before the conditional operation. A changed HEAD or base requires renewed evaluation and any candidate-bound decision. After merge compare resulting parent/tree and inspect applicable push checks. Suspend affected integrations on mismatch, failed or missing evidence, or material uncertainty. Preserve evidence and recover through a protected corrective or revert PR. The owner can suspend or revoke authority at any time. Record scope and reason in the existing coordination record, stop affected merges immediately, and resume only after the owner explicitly reinstates a validated boundary.

### Exceptional transition route

| Stage | Authorized route and gate |
| --- | --- |
| A2 / T1 / P1 | Prepare the focused governance-only PR from verified protected `main` to `main` under the owner-approved exception. Separate owner authorization for the exact merge and validation on `main` are required. Operational P1 remains open until the policy is effective and the owner accepts its temporary limitations. |
| A3 / T2 / P2 | After operational P1 and separate A3 authorization, reconcile the approved `integration/v0.6.0` candidate with the then-authorized `main` base on an isolated task branch. Review both histories, resolve conflicts, preserve existing controls and test the resulting candidate. Exclude PR #451 and other unapproved work. A3 permits an expressly scoped draft PR if needed and grants no protected merge authority. |
| A4 / T3 / P3 | Promote the reconciled candidate through an exceptional protected PR to `main`, using a live permitted method and separate owner authorization for each exact PR, HEAD, base and reviewed diff. Serialize promotions and verify the resulting tree, source mapping and post-merge checks. |
| A5 / T4 and T5 / P5 | Separately authorize target policy and any administrative changes. Preserve existing protections until replacements are validated. Before activating standing Model D authority, verify positive and negative controls, recovery and identity limits at T5/P5 and obtain explicit owner acceptance. |
| A6 / T6 / P6 | Resume the separate documentation-only specification task only with A6 authorization. Its exact protected merge retains separate owner authorization even if routine autonomy has been activated. |

### Escalation criteria

Stop the affected work and present the evidence, options, risks and recommendation to the owner when any approved criterion applies. Continue independent authorized work only where safe. Routine failures may be diagnosed and fixed within scope. Escalate persistent failures and proposed acceptance changes. Silence does not grant approval.

| ID | Escalate when |
| --- | --- |
| ESC-001 | An approved requirement needs to change. |
| ESC-002 | A significant architectural change is needed. |
| ESC-003 | A security compromise or reduction of protection is proposed or required. |
| ESC-004 | Governance or mandatory controls would change. |
| ESC-005 | A new external dependency has material impact. |
| ESC-006 | An operation is destructive or difficult to reverse. |
| ESC-007 | Acceptance criteria cannot be met. |
| ESC-008 | Technical uncertainty has material consequences. |
| ESC-009 | Complexity or maintenance burden would materially increase. |
| ESC-010 | Release publication or operational acceptance is involved. |

### Integration controls

These controls apply to transition merges alongside separate owner authorization. They also define the eligibility baseline for future Model D integration. Record **every original applicable acceptance criterion PASS** before merging. Any applicable failure or mandatory unverified control blocks the affected merge.

| ID | Required control and evidence |
| --- | --- |
| CTL-001 | Confirm the approved functional and technical scope against the issue and full effective diff. |
| CTL-002 | Resolve mandatory escalations and record the decisions. |
| CTL-003 | Verify applicable tests and CI/CD on the exact evaluated candidate, including all nine strict required common contexts, the additional main-only contexts where applicable, and their trusted producers. Inspect actual conclusions. Required checks must be completed/success. |
| CTL-004 | Review the implementation and its consequences at a depth appropriate to the risk. Obtain independent technical review where warranted by the risk. Preserve substantive technical and security review. Commissioned independent human review remains optional. |
| CTL-005 | Preserve tests, controls and negative/regression coverage. Never weaken them to obtain approval. A legitimate control change requires a separate ESC-004 decision. |
| CTL-006 | Verify live exact HEAD/base, full diff, ancestry, dependencies, mergeability and check evidence. Revalidate on change and use expected-HEAD conditional merge when supported. |
| CTL-007 | Trace the requirement through the existing issue, milestone and PR to the implementation. |
| CTL-008 | Verify the resulting protected commit/tree and applicable post-merge CI. If an unexpected failure occurs, stop affected integrations, keep evidence and investigate a corrective or revert PR within scope. A transition recovery merge needs separate owner authorization. |
| CTL-009 | Record exact evidence, justified scope and limitations using PASS / FAIL / NOT VERIFIED. |
| CTL-010 | Use the protected PR route. No unauthorized direct or force push, bypass, self-authorization, history rewrite or administrative change. |

### Enforcement and identity

Live GitHub rulesets enforce the configured protected PR route, history and ref protections, review-thread resolution, required status contexts and any applicable queue or review requirement. Existing GitHub Actions workflows supply the check evidence, including required test, milestone and dependency-security jobs. The owner decision tied to the exact candidate, the feature hold, scope, escalation, evidence review and preservation duties are procedural. The rulesets and CI do not establish owner-only merge authority or an enforced work freeze.

An independent authenticated Codex identity and actual permission segregation remain **NOT VERIFIED** (GOV-F025). Git authorship, co-author trailers and bot attribution provide no proof of authenticated authority. Keep the restriction procedural and report any identity limitation that blocks a required control. At T4 the owner retains the shared `teixemf` identity. The sampled PRs lacked formal reviews (GOV-F026), and the configured main rules require zero approving reviews. A record posted through this identity cannot distinguish an owner action from assisted execution. Use an explicit trusted owner instruction bound to PR, HEAD, base, diff and operation, record its provenance and verify the result. This narrow procedural alternative needs explicit owner risk acceptance where relied upon. Prior gate acceptance does not carry into P5. Reassess at T5. Independent human review and technical owner-only authority remain unproven. A mandatory boundary that cannot be demonstrated blocks the affected operation or standing authority. Any narrower procedural alternative requires explicit owner risk acceptance with documented limits. Use existing GitHub protections and workflows. This policy authorizes no new privileged mechanism or settings change.

GOV-F024 (automatic head-branch deletion on merge) must be checked before any A2 merge. Resolve any conflict with preservation through a separately authorized administrative decision. Preparation of the draft does not authorize that change.

### Harmonized routine integration authority (maintainer decision, 2026-11-25)

**Historical authority (suspended during transition).** [PR #245](https://github.com/repocache-project/repocache/pull/245) (2026-11-04, commit `63fae6adada334492081c598a3045f238f40a7c6`) adopted conditional merge or authorized queue admission for ordinary, fully accepted `integration/vMAJOR.MINOR.PATCH` PRs without repeated owner approval. [PR #454](https://github.com/repocache-project/repocache/pull/454) (2026-11-25, commit `da3dbe3227b78ee02a75d87e616f17d7c94326b9`) harmonized that administrative exception across issues and milestones. Specific holds, exceptional scope and risk decisions, and substantive acceptance remained binding. The merged PRs preserve the original decisions.

Specific owner holds, scope amendments, exceptional-risk decisions, ruleset-mandated approvals and all applicable technical, native and security evidence remain binding. Do not enable an unverified privilege path.

### Direct protected integration when the native queue is not required

The maintainer removed `integration/v0.6.0` from the native Merge Queue
ruleset on 2026-11-25; the `integration/v0.7.0` queue remains configured.
This is a recorded configuration observation, not an authorization to change
any rule. Verify live effective rules before each merge, never infer the
current queue requirement from this historical snapshot.

For separately authorized merges where no queue is required, serialize final integration operations, prefer
squash merge with the exact expected HEAD SHA, and require the candidate to
be up to date with the current protected base. If the base or head changes,
reconcile without force, repeat affected acceptance and exact-head CI, and
reassess before merging. Rely on GitHub's strict required checks and PR-only
protection to reject a stale candidate; never bypass them or directly push
to the protected branch. Confirm the resulting merge commit and protected
branch, inspect applicable post-merge checks, and pause affected dependent
integration if those checks fail or remain unverified. Where a queue is
required, use its supported admission mechanism only with explicit owner authority;
do not substitute direct merge for queue admission. Keep the `merge_group`
workflow triggers and all nine strict required contexts unchanged.

Any applicable FAIL, mandatory NOT VERIFIED, stale SHA, blocking review, material security issue or unresolved exceptional risk **blocks only the affected protected operation**. Remediate what is feasible and advance independent approved work; escalate only the precise unavoidable owner decision. Approval cannot turn a failed technical criterion into PASS. Routine coding, testing, commits and PR preparation need no intermediate maintainer prompt; a PR milestone is not a session stopping point.

The merge authorization requirement covers `main`, `release/*` and all protected `integration/*` refs. Exceptional security/architecture/contract/scope changes, initial queue pilots or ruleset/protection changes, signing, tagging, publishing, production and destructive operations require distinct explicit maintainer permission. Queue configuration, actual `merge_group` test evidence and authority to admit an individual PR are separate. No unattended auto-enqueue, bypass or human-review impersonation is allowed. The native queue alone cannot validate the original acceptance ledger or admission provenance.

## Evidence and handoff

For each focused PR, retain a concise record of:

1. Repository/PR, primary issue or milestone, exact HEAD and protected base, affected paths and accepted scope.
2. Applicable criterion-by-criterion PASS / FAIL / NOT VERIFIED results and specific source, test, CI, host or manual evidence; separate unverified wider issue/release/production criteria.
3. Actual GitHub check contexts, origins, outstanding reviews or discussions, mergeability and residual risk.
4. The specific owner approval with exact-SHA PASS evidence, operation outcome and post-merge verification, or a clear statement that merge permission has not been granted.

**Historical context:** [#176](https://github.com/repocache-project/repocache/issues/176), merged [#178](https://github.com/repocache-project/repocache/pull/178) and [#210](https://github.com/repocache-project/repocache/pull/210) originally governed review provenance. The global prerequisite is superseded; original acceptance evidence, issue-specific substantive reviews and non-delegated protected-operation limits remain binding.
