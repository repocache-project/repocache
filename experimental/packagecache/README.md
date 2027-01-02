# Signed package cache experiment

This module has no installed entry point. The only listener is a loopback test
fixture in a disposable container. It exercises a package route directly at
the TLS boundary. It neither replaces the NGINX renderer nor places another
cache between this decision and the client.

## Trust and policy

* A fixture supplies one package path and SHA-256 from the original build,
  an inventory of metadata hashes, a short native deadline and a scoped HTTPS trust
  anchor. An origin response cannot nominate its own digest or destination.
  The namespace covers all of those inputs plus origin, repository, signer
  and generation. Unknown targets, credentials and cookies are refused.
* Only unconditional, identity-compatible full package GETs enter unmodified
  [httpcache-kit v4.4.2](https://github.com/soulteary/httpcache-kit/tree/7bbd06985a9c43d8d78adf910163136d5dd8fa8d)
  (Apache-2.0). Go handles HTTP and TLS. The library handles lookup, age,
  storage, eviction and integrity records. Every complete package is checked
  against the independent digest before release. Native checks still apply.
* Accept a single public max-age or public plus absolute Expires. Preserve
  Date and supply zero only for absent Age. No validators enter the store.
  A hit must pass a second check using shared MaxAge, one second for rounding,
  elapsed lookup time, the 250 ms initial write budget and any absolute
  deadline. Fail closed near expiry. The test lifetime comes from the origin.
  No stale-on-error or hard real-time guarantee. A non-reusable response
  can still be delivered once directly. Downstream storage is disabled.
* Metadata, HEAD, native conditions, ranges and request restrictions take
  the direct path. Partial bytes remain subject to the native client's final
  verification. This fixture requires known lengths up to 2 MiB and four
  concurrent requests at most. Larger responses and unsupported wire forms
  are refused. No redirect, credential forwarding or arbitrary destination.
* All fixture routes in a process share one exclusive store, four transfer
  slots and one 16 MiB target for logical entries. An additional shared 8 MiB staging
  budget covers handler and backend leases including asynchronous writes.
  A refused stage can still deliver verified origin bytes. The hourly cleanup uses
  age since storage (one hour in the fixture), independently of HTTP expiry.
  Capacity can evict earlier. A failed stage can already have cost one
  or more LRU victims. A MISS is no guarantee of publication.
* On Linux, check available bytes, free inodes and mount writability before
  lookup, new staging leases and further reservations. Bypass under pressure
  or missing data. Retain the 32 MiB floor plus the entire staging allowance.
  After pressure require a further 4 MiB free. Stop at 128 free inodes.
  Refuse an unsafe initial open. The dedicated 64 MiB container tmpfs test
  allocates 32 MiB outside the store, requires a fresh native download and
  then restores a warm hit after releasing only that allocation.
  These thresholds are test inputs, not production defaults. Snapshots cannot
  reserve space against other writers or guarantee successful disk writes.
  Read-only remounts, delayed write failures, multiple processes, retained
  volumes and production permissions still require separate evidence.

Metadata ranges are refused locally. A full metadata GET with a changed hash
retires this generation for package requests before forwarding those bytes
to the native verifier. The final gate also covers in-flight responses.
Reactivation requires a new trusted inventory. This test guard cannot detect
an unseen publisher change, infer client history from a conditional request
or reconcile overlapping valid snapshots. Ordinary client requests carry
no signed generation identifier. Do not enable a changing repository on
the strength of this experiment.

## Reproduction and limits

From this directory with Go 1.27.5, run `go mod download`, `go mod verify`,
then `GOPROXY=off go test -mod=readonly -race -count=1 -timeout=90s ./...`.
The [native workflow](../../.github/workflows/server-native-package-cache.yml)
builds a static test executable and runs the guarded
[driver](../../scripts/ci_native_package_cache.py) on Debian 13 and AlmaLinux 10.
No maintainer keys, host source edits, package installation of the probe or
release signing. The disposable clients use their normal signed metadata
checks, scoped TLS and fresh state, with a separate RPM signature check.

For each family compare three direct downloads with cold, warm and expired
downloads under each policy. Require MISS, HIT, MISS, fresh origin metadata,
and independent origin package GET and payload byte counts. Exclude metadata,
handshakes and headers from the package savings. Refuse bad TLS, modified
signed metadata, a changed package and a stalled origin. Exercise recovery
with a new native client against the verified original source. This last
check does not test automatic failover.

There is no production source of authenticated inventories or deadlines
here. General repository compatibility, global storage safeguards, service
supervision, packaging and dependency distribution review remain open.
No change to FR-010, production architecture, installed behavior or release
acceptance. Roll back by removing the test integration. No data migration.
