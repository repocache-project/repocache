# Configuration-only repository additions with native signed metadata

**Milestone:** v0.6.0 · **Primary issue:** #95 · **Dependencies:**
#18/#27/#28/#29/#31/#64 and final native #19.

This Stage-A integration is the first bounded native package-manager integrity
check over a newly **configuration-only** APT or DNF repository mapping in the
existing REPOCACHE-generated NGINX cache. Previous NGINX MISS/HIT fixtures
were metadata-*shaped* but did not prove the native package managers accept
cryptographically authenticated package metadata delivered via this route.

## Test-only chain

The job uses a fresh Debian 13 or AlmaLinux 10 Docker container, with a
read-only bind-mounted checkout. Package tools and NGINX installed in the
container are stock distribution packages. The Python test refuses ordinary
host execution and requires the explicit disposable Docker intent marker.

1. Build a synthetic APT repository with a real, ephemeral Ed25519-signed
   `InRelease`, SHA-256-specified `Packages` index and a harmless .deb
   fixture, or a DNF repository with real ephemeral signed `repomd.xml`,
   a no-script/noarch RPM, independently verified private RPMDB signature.
   Both fixtures and private signing keys exist **only** in the short-lived
   container; never use or advertise the REPOCACHE release publisher key.
2. Replace the example repository metadata *as configuration*, not source:
   select one new custom ID, enable the corresponding approved APT/DNF
   layout, set a fixed HTTPS upstream base URL, validate a public IP pin,
   render a REPOCACHE NGINX cache fragment and explicitly assert there is no
   activation/catalog authority.
3. In the **test-only** NGINX configuration, remap exactly the validated
   public-pin server line to a separate loopback TLS origin. Preserve generated
   HTTPS, SNI, source/path restrictions and cache behavior; NGINX runs with a
   distribution-owned worker and disposable cache directories.
4. Run a native `apt-get update` followed by `apt-get download` or DNF
   signed metadata refresh followed by download-only, using exclusively
   temporary package-manager sources, caches, CA trust and the ephemeral
   repository signature key. Native signed metadata verification and package
   SHA-256 (and the separate RPM signature) must PASS. No package is installed.
5. Request the signed metadata and original package over the generated HTTPS
   repository URL twice, prove the *second* native NGINX response is HIT and
   byte-identical to the signed fixture, and prove actual upstream contact.
   The APT case also refuses a wrong-CA native package-manager refresh.
6. To prove a real negative path, render a test-only `proxy_cache off`
   candidate for that repository, validate `nginx -t`, reload only the private
   NGINX master, and wait for old workers to exit. Tamper with the signed APT
   `InRelease` or DNF `repomd.xml.asc` in the fixture, then require a
   **fresh** native package-manager metadata cache to reject it. Confirm the
   tampered upstream response was actually requested; a previously cached
   authentic object is never misclassified as a signature failure.
7. Terminate the private NGINX process and local TLS origin; the CI container
   and all keys, sources, package caches and artefacts are destroyed.

## Measuring package reuse

Run step 4 twice before the independent HTTP probes and twice more after
switching the same route to cache-off in step 6, before tampering. Each
download has a fresh native client directory, including metadata, cache
and download destination. Require one full package GET per client, with
the same authenticated fixture and byte checks in both modes.

The disposable NGINX access log records the path, method, status, body
bytes sent, cache status, upstream status and upstream response length.
Match each package transfer to the origin request and response records.
The cold MISS must receive one complete body from the origin. The warm
HIT must have no origin request. Each cache-off client must fetch the
whole package from the origin. Missing observations, extra attempts and
partial responses fail the comparison. Report both differences separately.

Only package requests and response body bytes received from the fixture
origin count. The comparison excludes metadata, headers, TLS overhead,
expiry and real-world hit rates. Production logging and policy are unchanged.

Both matrix jobs must complete successfully alongside all required checks
on the exact tested HEAD.

## Not claimed

Ephemeral CI signing is **not** publisher-key signing, production APT/DNF
repository trust or a real installed root key. This is not a live systemd
NGINX service, SELinux enforcing, an authorized repository lifecycle writer,
an all-time stable ID ledger, a published client catalog, a real authorized
force-cleanup path or a signed deployed artifact. The generated NGINX
configuration is applied **only** by an expressly isolated disposable
test process after `nginx -t`; the actual source code does not expose any
write/reload authority.

Existing standalone native APT/DNF signed transport tests also cover altered
package payloads. This integration additionally demonstrates that *tampered
signed metadata* is refused through the **generated NGINX route** with a
validated cache-off generation and genuinely fresh manager metadata. Do not infer that production catalog/NGINX
atomic activation or full issue #95 AC1–AC7 has passed before #31/#64
and the final booted Debian 13 / AlmaLinux 10 campaign in #19.

## Native signed package-manager rejection during active-route withdrawal

The same disposable Debian 13/AlmaLinux 10 test now goes beyond
verified APT/DNF signed package manager cache MISS/HIT. After a
successful signed metadata and download, it disables the desired
repository in a newly validated candidate, removes all generated NGINX
routes and zones for that ID, validates stock `nginx -t`, reloads
only the private process and waits for old NGINX workers to exit.
The real package manager uses an entirely fresh metadata cache and
**must fail** to update against the now-404 route. Direct HTTPS
request to the withdrawn path must also return 404, and the
independent signed upstream must receive **zero** follow-up hits.
Recorded NGINX cache objects retain their SHA-256 and inode across
withdrawal. A separate test-only restoration of the original candidate
then verifies fresh native APT/DNF metadata signature acceptance and
second HTTPS request **HIT** with signed bytes identical to the fixture.

This is a real data-plane and package-manager Stage-A regression, but
**not** the installed authenticated lifecycle, catalog publication,
protected tombstone reallocation, actual root-mounted filesystem
ownership, power-loss recovery, systemd or enforcing SELinux acceptance.
The CI-only signing keys are independent ephemeral fixture keys.
