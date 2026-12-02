# Automatic upstream IP rotation — implementation guard for #28/#95

**Scope:** v0.6.0 managed repository backend. **Status:** approved
operator requirement; implementation **PARTIAL / NOT OPERATIONAL**.
PR #215 is merged as the non-activating DNS/pin/NGINX foundation.
PR #227 adds bounded candidate DNS lookup, multi-host cycle deadlines and scheduling hints; neither
PR constitutes service installation or production activation. The maintainer explicitly selected
**Option A with automatic updates**: no administrator shall need to
maintain upstream IP addresses manually when approved mirrors change DNS.

## Contract

- An administrator approves and manages repository metadata and its exact
  HTTPS hostname/allowed-host identities. IP addresses are **not** a routine
  operator-maintained input or a second user-managed repository object.
- A trusted managed-service scheduler periodically resolves all required
  A/AAAA destinations for already-approved, enabled repositories. Its
  interval is bounded (recommended minimum five minutes) with per-host
  jitter, network-failure backoff and reload deduplication. There is no
  DNS TTL claim: the standard `getaddrinfo` API does not return TTLs.
- Every observed address must pass public-destination policy. **One**
  private, loopback, link-local, metadata, multicast, reserved,
  IPv4-mapped or malformed address rejects the **entire** proposed refresh.
  DNS failure cannot authorize a hostname fallback or partially overwrite
  the current trusted pin set.
- A safe changed answer set is only a **candidate**. Compare with the
  authenticated last-known-good state while holding its exclusive lock,
  using the expected generation. Persist only via the #31 transaction
  journal and the #28/#95 native activation engine.
- NGINX must connect **only to numeric, controlled pin destinations**,
  never independently resolve the approved hostname at proxy-request
  time. The original approved DNS name remains the HTTP Host and the
  TLS verification/SNI name; verification remains enabled using a
  validated CA bundle. Reject arbitrary redirect origins and unapproved
  dynamic `proxy_pass`/open proxy patterns. Prove the final configuration
  on each supported distro's packaged NGINX, including IPv6.
- Stage on owned paths, check complete config with `nginx -t`, reload,
  verify observed exposure and package-manager metadata integrity, then
  atomically derive/publish the catalog from actually active mappings.
  On any failure, restore/reconcile last-known-good pins, NGINX, catalog
  and protected generation. Do not mutate client APT/DNF source files.
- Rebinding to a new **public IP for the same approved hostname** needs
  no routine human action. Changing the allowed hostname, trust material,
  repository identity, or authorization remains a distinct controlled
  administrator operation. Existing-NGINX adoption or host firewall
  mutation is never implicit.

## Staged delivery / evidence

| Work item | Acceptance |
| --- | --- |
| Strict, bounded, complete caller-supplied DNS snapshot rejection | Merged in PR #215; static no-network validation only |
| Explicit, bounded DNS refresh of approved active hosts | Pure candidate planner merged in #215; bounded isolated resolver and shared cycle budget implemented in PR #227; exact-HEAD CI/acceptance independent |
| Semantic no-op detection and changed pin candidate | Merged and native tested in #215; #227 proposes scheduled attempt deduplication (not an activation commit) |
| Periodic daemon/timer with jitter, backoff and safe recovery | Jitter/backoff candidate scheduling in PR #227; no installed daemon/timer or durable, service-safe recovery |
| Protected state/ID authorization, locking, journalling and generation | PRs #222/#224 merged as inert protected-state and read-only locked-manifest foundations; privileged writer, trusted approval and activation still NOT IMPLEMENTED |
| Deterministic candidate NGINX upstream/location fragments (literal IP, hostname TLS, redirect denial) | Merged in #215; isolated packaged NGINX TLS/SNI, redirect and syntax tests; not production SSRF proof |
| Actual pinned NGINX runtime enforcement, staging/reload/rollback | NOT IMPLEMENTED |
| Atomic verified exposure and derived catalog, native cache HIT/integrity | NOT IMPLEMENTED |
| Native Debian 13 + AlmaLinux 10 systemd/SELinux/NGINX evidence | NOT VERIFIED |

**Security boundary:** the merged `propose_automatic_upstream_refresh`
function is not the scheduler and does not install a timer, update
NGINX, authorize a route, perform a connection, persist pins or publish
a catalog. The function's outputs are not approval provenance. Never
enable an operational command based only on this module.

**Safety fallback:** if DNS is unsafe or unreachable, keep the trusted
last-known-good configuration rather than authorizing new destinations.
Availability is not guaranteed: old pins may stop working, and APT/DNF
upstream fallback must be verified separately on actual clients.

## Candidate fragment notes

The bounded, purely functional `server_nginx_pin_render_v1.render_pinned_upstream_fragments` returns a proposed `http{}` upstream block and separate `server{}` route and redirect-denial locations. Both are **inactive strings**, not a trusted install document or deployed include. The input CA file reference and upstream URL path must be NGINX-directive-safe (no semicolons, whitespace, percent escaping, variables or shell syntax), in addition to the strict installation schema. Redirect responses (301/302/303/307/308) are intercepted and mapped to 502; `proxy_redirect off` alone would not have prevented a client from following an unapproved redirect. Additionally, `proxy_ignore_headers X-Accel-Redirect` prevents an upstream from triggering internal NGINX location redirection; `proxy_hide_header X-Accel-Redirect` prevents this control header from leaking to a client. Both are distinct controls and are tested with a separate internal location. Only GET and HEAD are forwarded. TLS hostname/SNI comes from the approved upstream hostname, while the NGINX server group contains only numeric pinned IPs. No generic HTTP proxy is exposed.

Integration must validate that the final managed NGINX configuration uses **only** these destinations; must not combine the fragments with dynamic host-based fallback. The CA bundle must be an existing, correctly owned, verified operating-system trust store; the path string alone is not evidence. The isolated integration checks observed SNI, rejection of both trusted-but-wrong-hostname and untrusted-CA certificates, all five denied HTTP 3xx redirect statuses, and attempts TLS over IPv6 loopback when the disposable runner supports it; the real public-IP network path and native systemd/SELinux remain unverified. Separately configure robust metadata/artifact freshness, APT/DNF signed metadata and cache correctness through the full #28/#95 engine. Do not install this fragment in a production listener until full native TLS tests, ownership, transaction rollback and catalog consistency are demonstrated.


## Direct refresh uses a bounded DNS worker (#28)

The direct `propose_automatic_upstream_refresh(..., resolver=None)` path now
uses the same short-lived, isolated, timeout-bounded Python DNS resolver as
the scheduled refresh path. Previously this direct entry could invoke libc
`socket.getaddrinfo` without a time limit, blocking the controlling process
indefinitely if system DNS stalled. An explicitly injected test resolver
remains available for deterministic Stage-A tests only. A timeout refuses
all pin changes with a fixed, redacted error; it never falls back to an
unchecked hostname, alters the old pins, reloads NGINX or publishes a
catalog. The future privileged scheduler and its cumulative cycle budget
remain separate requirements; no automatic running timer is installed.

### Public cache eligibility in the candidate renderer

Mutable release, signature and index URLs go to the pinned origin on every
request. The supported cacheable subset consists of plain APT pool packages,
SHA-256 by-hash indexes, RPM packages and selected SHA-256-named compressed
repodata indexes. The original request target must match the layout. Encoded
targets and queries pass through. The native client still verifies repository
metadata and package hashes or signatures.

The stock NGINX maps require a complete 200 response with explicit public
freshness. They accept public with an absolute Expires, or a single positive
max-age when the origin Date matches the UTC worker clock to the second.
NGINX 1.26 measures relative lifetimes from receipt. Older Date, upstream
Age, missing freshness, private/no-store, Set-Cookie, Vary, content encoding
and partial representations stay out of storage. This narrow profile can
reduce hits on public CDNs. Requests with credentials, validators, ranges or
cache directives bypass both cache lookup and storage. Public routes forward
only the enumerated native request headers. HEAD retains stock GET parity.

The key binds the repository ID, canonical origin/port/path, layout and key
references, allowed hosts, pinned address set, upstream CA path and request
representation. A changed identity starts cold. No cache payload is deleted.
In-place replacement of trust material at the same path requires a trusted
lifecycle transition before activation. The existing per-ID storage paths
and their aggregate capacity remain a separate installation constraint.
