# Acceptance stages — CI implementation, native hosts and release evidence

**Scope:** every maintainer-selected milestone and release (`vMAJOR.MINOR.PATCH`),
including future releases; no version-specific exception is implied.
**Adoption:** only the version merged into protected `main` is effective; an unmerged proposal cannot approve its own protected integration.
This process stages delivery and evidence; it does not narrow the accepted
product, OS, CLI, security, compatibility, rollback or release requirements.

An intermediate delivery records the owner-approved subset, exact main commit, executed evidence and outstanding criteria. Development integration, this delivery and native candidate validation each establish only their scoped results. Release requires separate authorization for the exact authenticated bytes. Final operational acceptance requires the owner's decision on the tested installation in the intended environment.

## Separate the deliverable from the final deployment proof

**Stage A — implementation acceptance in CI.** Organize work into the smallest
independently useful, reviewable increment of an existing issue. Complete code,
negative/security tests, applicable real APT/DNF or NGINX work in disposable
Linux environments, compatibility, rollback and deterministic integration
checks. Use exact source HEAD, parent/base, current rulesets and every
required/applicable GitHub check. Do not repeat unchanged acceptance evidence in each PR or agent checkpoint: link the exact-run results and keep wider remaining criteria on the original issue. The [fast path](DEVELOPMENT_FAST_PATH.md) never authorizes activation from a Stage-A success. A source-only helper, sandbox transaction,
staged release candidate or non-activating policy module may be integrated
*only if its own explicitly approved, bounded acceptance criteria all PASS*.
It must not expose an unverified privileged/write/production path. Never use
"CI-only" to rename an incomplete live feature into a PASS.

**Stage B — system-level/native acceptance.** For release and feature criteria
that intrinsically require a booted host, perform a coordinated **final**
Debian 13 and AlmaLinux 10 (SELinux enforcing where relevant) campaign on the
assembled, exact, installable candidate. Test actual systemd/NGINX/TLS,
least-privilege installed files and worker, native APT/DNF source changes,
signed package metadata, cache HIT/miss and upstream fallback, restart,
same-version repair, concurrency, power/interruption recovery and foreign
ownership refusal as applicable. GitHub-hosted distro containers are useful
Stage-A evidence, never a substitute for booted VM evidence. If an approved
feature can be completely and faithfully proven in CI, do not require a
redundant VM gate; if a VM is inherently needed, mark it NOT VERIFIED until
run. A booted VM may itself be orchestrated by suitably equipped CI; what
matters is the faithful native environment, not who hosts it.

**Stage C — security and publisher acceptance.** Preserve issue-specific
maintainer operational decisions, non-delegated merge holds and substantive security gates; independently
commissioned human review is optional for all issues. Preserve real private-key
Ed25519 signing outside CI, exact signed candidate verification, authorized
staging/tag/publishing and immutable public readback/postpublication smoke.
Neither Stage A nor Stage B automatically authorizes Stage C. These steps
occur only when their genuine inputs and separately required permissions exist.

### Owner signing only at the final release boundary (option C, 2026-11-22)

- **Stage A (source/CI):** ordinary code, signed-input parsing, privileged worker protocols, native installer logic, failure injection and signature-refusal tests use source-built artifacts and, where authentication is exercised, fresh disposable test identities. A real publisher private key or published owner-signed artifact is **not a prerequisite** to safely integrating a scoped change with complete applicable Stage-A acceptance.
- **Stage B (native functionality):** booted Debian 13 and AlmaLinux 10 (SELinux enforcing where relevant) guests may exercise the *unchanged signature-verifying install path* with explicitly disposable test-signed artifacts and guest-local trust anchors. Verify exact build SHA, identity provenance and logs; never install those anchors on production hosts. Record each operational criterion separately; a test-signed host run is not owner-signed release acceptance.
- **Stage C (official release):** after the final reviewed source is promoted/frozen on protected `main`, the maintainer authorizes the official version/tag/build and signs the **exact final** candidate using the offline, owner-held Ed25519 key. Only this real signed candidate can satisfy #76/#88 publisher-specific acceptance, authorized Draft staging, immutable-asset identity, final signed-candidate tests and public publication. These operations keep their separate permissions and must occur in the existing protected order.
- **Issue ownership:** #31's original five install/reinstall, same-version repair, NGINX rollback, foreign-state preservation and interruption-recovery criteria are functional/native criteria; their full applicable Stage-A/B acceptance can be evaluated and the issue closed **without owner-key signing**, if every native/privileged requirement is actually proven at the correct revision. Release authenticity and final signed-candidate delivery remain with #76/#88 and the release gate. If any issue's criterion specifically tests genuine publisher signing, it remains a Stage-C criterion until real evidence exists. Do not reclassify missing runtime, security, provenance or native proof as publication-only.

**No product trust downgrade:** no unsigned-install escape hatch, no fallback from failed Ed25519 verification, no trusted key sourced from downloaded assets and no promotion of synthetic CI/VM signatures into owner approval. Preserve fail-closed refusal for unsigned/modified artifacts and existing required CI/security checks. A SHA-256 digest alone is not publisher authentication.

## Reusable milestone algorithm

1. Check the protected default branch, original issue criteria, existing PRs,
   actual code, selected release and its current dependency graph. Do not
   invent milestone scope or an already approved production writer.
2. For each requirement, record its **evidence owner**: A (executable in CI),
   B (booted/native system acceptance), C (owner/security/signing/publication),
   or A+B/C where applicable. Record exact observable PASS conditions.
3. Track CI-only independently accepted increments in their existing focused
   PRs; keep a wider parent issue OPEN until its own full criteria PASS.
   If an existing PR mixes independently separable code with unachievable
   host-only acceptance, isolate the safe increment with the least disruptive
   scoped branch/PR change; preserve provenance and dependency/order.
   Do **not** bulk rewrite or retarget stacked branches.
4. Bring the **complete functional code** to Stage A: write the privileged
   install/apply and native fallback mechanisms, integrate them and execute
   available security, package manager, failure-injection and end-to-end CI.
   Deferral of VM testing is **not** deferral of this implementation work.
5. Prefer reproducible, isolated booted QEMU/KVM guests in GitHub Actions where they faithfully exercise native systemd, AlmaLinux SELinux enforcing, real installed services and negative cases. The PR #237 experimental pinned-image VM harness is a reusable starting point, not blanket evidence for other issues or a substitute for the final signed artifact. Keep images digest-pinned, ephemeral and independently verified, with exact SHA/guest/test logs and fail-closed bootstrap. Do not label synthetic signing or incomplete installed-product flows as release acceptance. Where hosted VMs cannot faithfully reproduce the target or necessary permissions, retain the final maintainer VM campaign. Before asking for VM work, freeze an installable candidate and runbook:
   exact source SHA/asset digests, fixture provenance, install/repair/rollback,
   OS/kernel/systemd/SELinux commands, expected outcomes, negative cases and
   redacted machine-readable logs. Consolidate overlapping native tests into
   one release campaign; carry results back to every affected original issue.
6. After the final booted/native campaign, resolve any FAIL by implementing
   and retesting in CI first, then rerun only impacted native checks. Perform
   separately authorized publisher/release gates, close complete issues and
   the milestone only when all their original mandatory criteria are PASS.

**Evidence states:** PASS = executed at the required environment and exact
revision; FAIL = verified defect; NOT VERIFIED = missing/stale/wrong-environment
test, missing mandatory technical security evidence or absent approval; NOT APPLICABLE = a requirement
explicitly superseded by an authenticated maintainer decision, with provenance.
A VM-only requirement is not a PR Stage-A criterion *only where the
maintainer-approved scope of that PR genuinely excludes native activation*.
An original issue may remain NOT VERIFIED while its safe prerequisite PR
is integrated. A narrower pre-merge evidence requirement needs an authenticated,
issue-specific scope amendment where the accepted issue originally required
full native or security acceptance before any linked PR merge. Never silently
reclassify an applicable criterion to avoid a merge gate.

## Integration, queue and protected operations

Every Stage-A PR still needs full scoped source/security review, its own
original applicable criteria PASS, exact source/base/check identity,
dependencies, required checks and no blocking risks or review threads.
The [transitional governance policy](PR_REVIEW_GOVERNANCE.md#transitional-governance)
suspends the previous `integration/vMAJOR.MINOR.PATCH` delegation and requires
separate explicit owner authorization for every protected transition merge
and for any required queue admission. An active native queue or green checks
are not self-authorization.
Specific merge holds, scope decisions and technical security acceptance
remain mandatory; separately commissioned human review is
optional for every issue. This does not waive GitHub ruleset approvals. Unusual scope/security
changes, native queue pilots/rulesets, tags, signing, staging, publication,
production or destructive operations retain their separate authorizations.

Do not create an issue or PR solely to hold Stage-B evidence if an existing
release installation/testing issue can own it. Do not claim a milestone is
complete because many small CI PRs merged; a complete operational release
still needs every applicable original B/C criterion. Keep all code, PR,
review and acceptance records in English; identify exact SHA and environment.
