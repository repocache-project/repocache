# Release lifecycle — any maintainer-selected stable vX.Y.Z

Protected `main` is the single authoritative development baseline. Create short-lived task branches from current `main` and open focused PRs targeting `main`. Serialize protected integration and verify the resulting source commit SHA and tree under the [transition authority hold](PR_REVIEW_GOVERNANCE.md#transitional-governance). Apply the [acceptance stages](ACCEPTANCE_STAGES.md) and original native/security criteria to each deliverable.

Preserve `integration/vX.Y.Z` and `release/vX.Y.Z` refs and their evidence. PRs #230, #183 and #231 are historical migration records. The `integration/v0.6.0` baseline was reconciled in #480. The queue on `integration/v0.7.0` retains its existing protections. A blocked release permits independent approved work within the transition hold.

## Ordered execution

1. Select the objective and approved scope. Assign SemVer to delivered versions.
2. Integrate accepted development increments through protected PRs. Verify strict checks and the exact result of squash or rebase.
3. Identify the candidate by protected main commit, tree and reviewed dependency set. Retest any change. Coordinate booted native acceptance for the assembled candidate.
4. **Optional pre-release host trials.** A bounded `alpha` or `beta`
   experiment may install a byte-identifiable candidate from the frozen
   main commit on disposable or purpose-built Debian 13 / AlmaLinux 10 machines,
   with owner approval for the test environment and explicit rollback.
   Record the source SHA, asset hashes, host OS/kernel/systemd/SELinux,
   commands, outcomes and failures. These are **not** stable releases or
   replacements for owner-signed final acceptance. Do not reuse production
   signing keys for improvised test artifacts or expose production services.
   No prerelease tag, GitHub publication, production deployment or new
   artifact profile is implicitly authorized. Skipping alpha/beta is valid.
5. **Verify the final candidate.** Record the scoped acceptance, native results and exact protected source before authorizing a release build.
6. **Freeze final source and build.** Only the newly verified
   protected `main` source is eligible for the official stable tag. A separate
   owner authorization is required for that exact tag/SHA and manual
   `.github/workflows/release.yml` dispatch. This existing workflow
   enforces that the tagged source is an ancestor of `main`, that the tag
   matches the packaged project version, and that it only produces an
   **unsigned** candidate; it does not sign or publish.
7. **Authenticate, sign and accept.** Apply the actual version-specific
   signed-candidate and compatibility policy, genuine owner-held Ed25519
   signature, official unsigned build run and independent #74-G4 readback.
   Execute the full #76/#88 genuine signed-candidate installation,
   clean first v0.6.0 installation with legacy-state refusal (no v0.4.0 upgrade),
   or explicitly supported prior-version upgrade for subsequent releases,
   repair, rollback, negative/security
   and two-native-OS acceptance as applicable. Store PASS / FAIL /
   NOT VERIFIED evidence for the exact SHA and signed bytes. A changed
   candidate demands a new review, source identity and complete re-test.
8. **Publish only with separate permission.** Confirm eight-asset identity
   and immutable public release safeguards, perform last-moment drift
   verification, and obtain distinct approval for stage, final publish and
   any production activation. Run postpublication immutable public smoke
   and record exact hashes, source, tag, workflow and host evidence.

## Distribution and tag authority

OQ-007, FR-018 and SR-011 remain open for any alternative distribution implementation. Bind the trusted repository and publisher identity to the exact version, commit, controlled dependencies and authenticated integrity reference. Retain the current signed release path and refusal of unsigned or tampered sources. Installation requires explicit owner authorization. Automatic installation and production use of test trust are prohibited. The retained engineering controls do not add an own-signing requirement to the functional MVP.

Ruleset #25436613 restricts creation, update and deletion of `v*` tags with no bypass actors. An owner-controlled creation path preserving immutability is **NOT VERIFIED**. Before any release, the owner must verify a least-privilege route for the exact tag and commit, authorize it separately, and verify the immutable result before dispatch. Do not trial a real tag or relax protection. Publication is **NO-GO**. Request explicit owner carry-over of unresolved distribution implementation and tag authority as blocked release-specific obligations at P4. Preserve the historical v0.4.0 release and its eight assets.

## Correctness and trust rules

- **Preliminary host trials** provide evidence for their exact input only. Genuine signed-candidate acceptance remains a separate release gate.
- **Version-specific trust.** The reviewed `scripts/draft_release_gate.py`
  accepts only the v0.6.0 clean-first profile and refuses prior installed
  versions. Genuine owner-signed candidate and postpublication evidence
  remain required under #76 and #88. Future versions require separate
  review of their compatibility policy, source identity and signatures.
- **Hotfixes.** Route a focused hotfix PR from current main to main. Changes to historical refs require individual owner authorization.
- **No implicit protected operations.** Feature implementation,
  documentation, branch creation and test planning are not permission
  to merge into a protected branch, change GitHub rulesets, tag,
  sign, stage, publish, delete historical refs, or activate production.
- **CI is not production proof.** Hosted userspace containers are not
  booted target hosts; synthetic signing keys do not prove true owner
  signing, and a Draft Release is mutable until final publication.
  Follow `docs/RELEASE_ACCEPTANCE_POLICY.md`,
  `docs/SIGNED_CANDIDATE_ACCEPTANCE.md`,
  `docs/DEVELOPMENT_WORKFLOW.md` and original issue criteria.

## Resuming parallel AI sessions

Resume at the last verified approved task, refresh only changed GitHub source/target SHAs, relevant requirements and checks, and avoid repeating the historical bootstrap. Keep issue-, PR-, native-host- and release-level gates separate. A missing requirement blocks its affected operation, not unrelated authorized work.
