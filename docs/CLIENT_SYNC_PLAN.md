# Read-only client repository synchronization plan

**Status:** Phase-1 draft implementation for [#24](https://github.com/teixemf/repocache/issues/24); **NOT** an APT/DNF apply engine.  
**Targets:** Debian 13 and AlmaLinux 10; native behavior remains NOT VERIFIED.  
**Interface:** `repocache-client repos sync` (read-only). `repos sync --apply` remains explicitly refused.

## Output and security contract

When a current, HTTPS-validated server catalog is available, sync inventories the local package sources and emits an *advisory* plan. Each entry keeps existing fields (`name`, `type`, `source`, `urls`, `enabled`, `route`, `supported`) and adds:

```json
{
  "plan": {
    "status": "candidate",
    "reason": "native-fallback-and-trust-not-verified",
    "action": "none",
    "apply_eligible": false
  }
}
```

The response also contains `dry_run: true`, `planned_changes: 0` and `plan_summary` status counts. **A candidate is not approved for a write**: APT/DNF fallback, package signature policy, authentication context, TLS scope, file ownership and drift still require verification.

| Status | Meaning |
| --- | --- |
| `skipped` | Disabled locally or absent from approved server catalog; leave unchanged. |
| `blocked` | Known unsafe/ambiguous source (credentials or URL parameters, weak signature/TLS policy, invalid URL, or cache-only source without verified fallback). |
| `review` | Existing mixed cache/upstream route or DNF `mirrorlist`/`metalink` indirection. Merely having mirror URLs does not demonstrate native fallback. |
| `candidate` | Every direct source URL is recognized by the active catalog and the repository format is recognized. Eligible for further checks **only**, never for mutation. A partly matched set is blocked. |

Only sanitized URLs are emitted; private source URLs or DNF credentials must not be logged. Other credentials can be stored out of band (e.g., APT auth.conf, DNF shared configuration), so the absence of an explicit credential marker **does not prove** that a source is public. The current parser is advisory, not a trusted full-fidelity source writer.

The current implementation intentionally does **not**:

- Write APT/DNF source files or mirrorlists, even with `--apply`.
- Establish package authenticity or native fallback guarantees.
- Change local trust anchors, SSL verification or package signature checking.
- Claim a full stable repository identifier contract or accept per-repository mutation targets.
- Activate remote Repository Requests or infer that catalog inclusion authorizes addition of new system package repositories.

## Tests, acceptance and follow-up

- Synthetic tests: single-line APT sources, deb822 `.sources`, DNF `.repo`, disabled sections, credential-bearing URLs, weak signature configuration, existing mixed routes, malformed/unknown sources, repeatable nonmutation and early apply refusal.
- This PR must pass the exact-head CI parser inventory and all required security/smoke workflows.
- Before **any** future `--apply`: define stable IDs, independently validate APT/DNF source grammar and configurations, preserve comments/ownership, prove supported fallback combinations on native Debian 13/AlmaLinux 10, and add transactional backups, locking, drift detection, interruption recovery and rollback. Failure means the source stays direct.
- Coordinate CLI changes with [#107](https://github.com/teixemf/repocache/issues/107) and authenticated submissions with [#22](https://github.com/teixemf/repocache/issues/22)/draft PR #46.

The catalog cache origin is compared against the configured server using HTTPS scheme, host and effective port, rather than just the hostname. A different port or plaintext HTTP is not an equivalent REPOCACHE server.


## Connectivity during `repocache-client check`

The required connectivity diagnostic uses its existing four-second timeout
once across DNS, TCP attempts in resolver order and the verified TLS handshake.
Each TCP attempt gets an equal share of the time remaining for untried
addresses. After a successful connection, TLS can use the remaining time.
The probe resolves the configured host once, connects to numeric
addresses and verifies the certificate against the original host. A TLS
failure ends the probe. Connection failure or an expired budget returns
`REQUIRED_CHECK_FAILED` (exit 1), retains local inventory and skips the
advisory catalog.

Ordinary users run the lookup in a disposable, isolated system Python process
with a clean environment and closed inherited descriptors. The resolver accepts
up to 32 address records and a 16 KiB reply. A failed or timed-out worker
fails the diagnostic. For root, group zero or mismatched real and effective
identities, the client retains in-process lookup to avoid launching a privileged
worker. A blocked system resolver in that path can still delay return. Late
answers are discarded in both paths.

The budget bounds network waits. Process startup, cleanup, local trust-store
loading and scheduling can add latency. Inventory and the separate advisory
catalog request are outside this budget. APT/DNF fallback and its timeout
policy are unchanged.

## Read-only diagnostic fallback honesty

The optional fallback check in repocache-client check is a diagnostic, not
an apply gate. A configured mixture of cache and upstream URLs never marks
native fallback as verified. It now reports NOT VERIFIED (nonfatal) whenever
any enabled local source uses a REPOCACHE route, regardless of whether that
source also contains a direct upstream URI. If all enabled sources remain
direct, fallback is reported as not applicable rather than failed. The check
does not contact a package manager, change any repository source, or claim
that a sandbox TLS metadata probe validates real signed package downloads.

This fixes the prior misleading success status for a merely mixed URL
configuration, while preserving non-interactive check exit behavior and
the fail-closed refusal of sync --apply.

## Active-only discovery boundary — strict v0.6.0 catalog validation

For the approved schema-1 discovery endpoint, the standalone client uses
exactly one configured HTTPS server origin. A catalog read disables automatic
HTTP redirects and ignores ambient proxy settings, requires native TLS CA and
hostname verification, an exact HTTP 200 from the original URL, and a
512,000-byte maximum body. The client refuses duplicate JSON fields,
nonfinite values and input beyond the decoder's nesting limit before
interpreting any source-to-cache mapping. The command reports a redacted
catalog error and preserves the package-manager sources.

Schema 1 has exactly the top-level `schema` integer and `repositories`
array, with each entry containing exactly `upstream` and `cache` URLs.
The client refuses Boolean/float schema aliases, unknown required fields,
duplicate upstream or cache mappings, insecure/noncanonical URLs, foreign
cache origins and arbitrary paths. Every cache mapping must have a canonical absolute slash-terminated
route, with no empty, dot, dot-dot, or encoded segments. The new native
active-only route format is
`/__repocache/repos/<canonical-repository-id>/`; the existing explicitly
approved legacy schema-1 `/debian/`-style route remains read-compatible.
This **does not** authorize adopting a legacy or changed route into APT/DNF
sources: UC-45 requires a new administrator decision for the exact URI
before any future privileged source write.
No catalog response is itself an administrative authorization, even if it
passes every validation. Signed native APT/DNF fallback, exact UC-45 route
consent, verified source ownership and durable rollback remain independent
prerequisites for any future `repos sync --apply`.

Tests in `tests/test_client_active_catalog_trust.py` exercise the parser,
duplicates, redirects, TLS-only opener, bounded response, origin/path checks
and non-publishing behavior. The repository's client/source transaction and
native OS acceptance requirements remain **NOT VERIFIED** until proven on
the appropriate installed environments.

## Installed server-origin configuration

Without an explicit `--server`, the client reads at most 4096 bytes from
`/etc/repocache-client/config.json` using independently opened Linux
directory/file descriptors with `O_NOFOLLOW`, ownership and no-group/world
writable checks, a single-link regular-file requirement and stable
inode/mtime/ctime rechecks. The only supported installed configuration key
is the canonical `server` HTTPS origin; duplicate keys, malformed/oversized
JSON, unsafe symlinked parent directories and changed files are refused.

If `--server` is provided, no installed config is read. A missing client
configuration does not authorize implicit DNS, DHCP, environment, example
host or proxy discovery. This boundary is read-only and does not authenticate
privileged source transactions or replace explicit UC-45 route approval.
Tests: `tests/test_client_installed_origin_config.py`.
