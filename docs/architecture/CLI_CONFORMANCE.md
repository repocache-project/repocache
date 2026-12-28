# CLI architecture conformance and migration plan

**Canonical design:** [CLI Architecture v1.0](CLI_ARCHITECTURE.md)  
**Tracking issue:** [#107](https://github.com/teixemf/repocache/issues/107)  
**Status:** Partial implementation under review; not a released public CLI contract.

## Versioned errors and exit statuses

The [CLI error/exit contract v1](CLI_ERROR_CONTRACT_V1.md) defines the
machine-readable `schema_version=1`, `ok` and stable `error.code/message`
fields for all three executables, while retaining existing numeric exit
semantics, including client `check=1/3` and signed updater `busy=75`.
This is additive for successful JSON results, but intentionally changes
legacy *string* JSON errors into a versioned structured object. Explicitly
review script consumers before the first CLI v1 stable release.

`tests/test_cli_error_contract.py` is a required CI gate. It proves parser
failures are JSON with no host mutation when `--json` is requested; it does
not validate future planned objects, native release activation or all
third-party consumers. The server's authenticated `update install VERSION`
extension in draft PR #114 must be reconciled to this contract before merge,
including its existing synthetic signed-release tests.

## Stage C signed update adapter after C8 merge

The exact-version signed update entry point `repocache update install VERSION`
reuses `updater.apply` and the authenticated upgrade chain. Under the merged
[JSON/exit contract v1](CLI_ERROR_CONTRACT_V1.md), signed upgrade failures are
versioned objects with `error.code` and `error.message`; existing
`status`, `performed`, `retryable`, busy exit 75 and error exit 2
remain compatible. Invalid or missing version arguments fail before update
dispatch. Legacy `repocache update` is a transitional mutating exception.

Parser and ephemeral signing tests are **not** evidence for native real
Debian 13/AlmaLinux 10 owner-signed install, repair or rollback (C7).


## Owner-approved Stage C adapter acceptance and separate native release gate

On 2026-10-24 the maintainer explicitly approved separating CLI syntax and
safe updater delegation acceptance (PR #114) from authentic native release
candidate acceptance. The signed release **authorization boundary is unchanged**.
No new release profile is enabled, no producer key is handled here, and no
untested owner-signed release may be published by merging this CLI adapter.

- **This PR must PASS:** canonical explicit `update install VERSION` parsing,
  before-side-effect invalid/missing version refusal, existing authenticated
  `updater.apply()` only (no alternative installer or signature bypass),
  legacy command compatibility, v1 JSON/exit compatibility, complete
  server/client/workstation inventory, security/negative/ephemeral-signature
  tests and all nine required CI checks on the exact reviewed branch head.
- **Release acceptance remains NOT VERIFIED / BLOCKING PUBLICATION:** [#76](https://github.com/teixemf/repocache/issues/76)
  requires a genuine owner-key signed candidate upgraded from immutable
  published v0.4.0 on Debian 13 and AlmaLinux 10, independently authenticated
  eight-asset legacy v0.5.0 profile, same-version repair, recovery,
  concurrency and rollback; [#85](https://github.com/teixemf/repocache/issues/85)
  retains complete CLI/TUI, dependency profile and native OS regressions.
  Actual systemd/SELinux/NGINX/TLS/APT/DNF boundaries require separately
  executed evidence where applicable. Docker-on-Ubuntu CI does not establish
  a booted target-host SELinux/systemd PASS.
- The unresolved v0.4.0 legacy source-member set versus newly introduced
  v0.5 modules is a **pre-signing release blocker** under #76. Neither
  synthetic signed fixtures nor a successful CLI integration resolves it.

This scope change supersedes the earlier designation of native C7 as a
**PR #114 merge blocker**, but expressly does **not** waive C7 or downgrade
any #76/#85 requirement. The approved separation is recorded in #107, #76,
#85 and the PR acceptance checklist.

## Source of truth and test gates

- The approved **design** lives in `docs/architecture/CLI_ARCHITECTURE.md`.
- `tests/cli_surface_inventory.json` lists the **currently registered** server and client command paths, including intentionally retained legacy paths. This is an exact inventory of installed source command registration, **not** a roadmap or a declaration that a planned feature is implemented.
- `tests/test_cli_interface_contract.py` compares the complete Typer and argparse command trees with this inventory. Any newly registered noun, action or alias changes the tree and fails CI until the inventory is reviewed and updated. The tests also cover representative argument placement, JSON output, help-only behavior, nonmutation and client sync refusal.
- `.github/workflows/tests.yml` invokes the contract test independently in the mandatory Python 3.12 and 3.13 job matrix. A missing test module fails the required gate.
- This automated gate **cannot prove semantics or security of new commands by itself**. New commands require explicit tests for authorization, errors, idempotence, preview, recovery, installation impact and Debian 13 / AlmaLinux 10 as appropriate.

## What this first implementation does

- Exposes `repo(s) list/ls`, `repo(s) show` and hidden legacy `repo(s) info` in the server parser. `log` is a hidden alias for `logs`. It does **not** implement the planned repository-mutation verbs.
- Adds server root-level `--json` as well as existing action-level JSON on previously supported finite queries; error messages for missing repository IDs use a stable symbolic code without renumbering the pre-existing exit status. Unsupported JSON modes, including unbounded `logs follow` and the existing privileged `service reload`, are explicitly rejected **before their side effects**, rather than printing misleading plain text.
- Enables root-, object- and action-level `--json` and `--server` in the standalone client; provides `repo(s) list/ls` aliases and object-only help. The four approved client commands retain their existing behavior and exit codes.
- No package source write, NGINX change, client submission transport, download, updater signing, new privileged helper or production activation is introduced.

## Stage B — diagnostic command namespace convergence

This scoped follow-up (#107) introduces the canonical **read-only** diagnostic
forms `repocache system status`, `repocache system check [--deep]` and
`repocache metrics show [--period PERIOD] [--repo NAME]`. Each forwards
to the same existing diagnostic implementation and accepts the established
global or action-level `--json` behavior. No extra network access is
introduced; the optional deep upstream probes remain opt-in.

The old root-level `status` and `health` remain available, and bare
`metrics [--period PERIOD] [--repo NAME]` retains its prior behavior via
an explicit compatibility callback. This **intentional transitional exception**
to object-only-help is documented and regression-tested until the deprecated
spellings can be retired under the project's release policy.

The text views of `system status`, `status`, `cache stats` and the dashboard
show used, total and free space for the filesystem containing the cache path.
Free space comes from the filesystem because reserved blocks can make it
smaller than total minus used. A measured zero appears as `0.0 B`. Missing
measurements show as unavailable or `N/A`, and the usage percentage is
omitted when capacity is zero. JSON byte counts are unchanged.

This stage does not add or remove any NGINX, APT/DNF, signed update or server
repository mutation capability. The exact common numeric exit-code registry
and versioned JSON envelopes are a separate integration dependency; payloads
and existing error statuses remain unchanged.

## Known transitional differences and dependent issues

| Area | Current source | Next gated work |
| --- | --- | --- |
| Server legacy `metrics`, `status`, `health` | Preserved alongside the new `metrics show`, `system status`, `system check` read-only commands (pending PR merge) | Test equivalent data/exit behavior and maintain the existing TUI; remove no old command before an approved deprecation/migration |
| `catalog publish` | Existing legacy manual export remains | #28/#95 must implement automatic read-only discovery before safely retiring the mutator; do not silently change authorization |
| Repository add/update/remove/enable/disable | Planned in v1.0, **not implemented by this change** | #18/#28/#95/#96 lifecycle, privilege boundaries, migrations |
| `repocache update --version` | Existing signed updater contract retained | Align with `update install VERSION` only with authenticated updater compatibility and rollback acceptance (#82–#85) |
| Client `sync --apply` | Still refused for safety in current released/merged source | #24: authenticated discovery, backups, verified rollback/fallback on both supported OSs |
| Client `submit --send` | Not exposed in current `main` | Draft PR #46 and #22/#17/#49 security gates; no listener activation by CLI normalization |
| Numeric exit statuses and JSON schema evolution | Existing codes and payload fields retained | Reconcile with concurrent client CLI architecture work; version schemas before an incompatible change |
| Workstation Release Operator | No installed executable in `main` | #88: implement `environment check` / `candidate ...` and add to the inventory with signed owner approval safeguards |
| Branch conflicts | Draft PRs #42/#52 edit server CLI; PR #46 edits client | Rebase or consciously reconcile before integration, never blindly copy obsolete parser code |

## Checklist for any future CLI PR

1. Link the canonical design and affected GitHub issue; identify object/action and authority boundary.
2. Extend the command inventory for **each supported executable**, and add behavior/negative/failure tests (including both accepted option placements where applicable).
3. Verify text vs JSON stdout/stderr, stable symbolic error identity, numeric status compatibility, object-only help, aliases, `--dry-run` safety and repeated idempotent operations where relevant.
4. Verify client source nonmutation, secure NGINX delegation, signed update/provenance or release authority as applicable; reject unsafe requests before side effects.
5. Run the required conformance matrix and CI checks on the exact PR head; record PASS/FAIL/NOT VERIFIED evidence per issue criterion.
6. Assess breaking changes against the two-stable-release deprecation rule **after the redesigned CLI has stabilized**. Never silently remove approved client command anchors.
7. Obtain explicit maintainer merge authorization after all mandatory gates are PASS.

**Not a security audit:** A syntactic inventory test catches unnoticed additions and removals, but does not authenticate command execution or replace independent security/operational acceptance requirements.


## Root entry mode and explicit JSON (#107)

A bare `repocache` with interactive input and output retains the existing
TUI startup. Non-TTY invocations retain the existing finite JSON status
behavior. Explicit `repocache --json` always selects noninteractive status,
even on a TTY; it never starts the TUI. The regression gate also checks
that a missing `update install VERSION` produces one versioned
`INVALID_ARGUMENT` document, exit 2, empty stderr and no updater call
with either approved JSON option placement. This reconciles the useful
test-only coverage from draft #139 without restoring its obsolete stack.
No new commands, updater paths or privilege changes are introduced.
